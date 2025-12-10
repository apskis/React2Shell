#!/usr/bin/env python3
"""
CVE Correlator for React2Shell Scanner
Queries NVD API and other sources to correlate scan findings with known CVEs

Version: v2.25.0
"""

import os
import json
import time
import requests
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import re

# CVE database for React/Next.js vulnerabilities
# This serves as a fallback when NVD API is unavailable
#
# NOTE: CVE verification status:
#   - CVE-2024-* entries are REAL CVEs verified in NVD
#   - CVE-2025-55182 is HYPOTHETICAL (theoretical RSC attack vector)
#   - CWE-* entries are weakness classes, not specific CVEs
#
KNOWN_CVES = {
    # React Server Components / React2Shell
    # NOTE: This is a HYPOTHETICAL CVE for theoretical RSC RCE attack vector
    "CVE-2025-55182": {
        "description": "React Server Components RCE via malicious RSC payload",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "affected_versions": ["19.0.0", "19.0.1", "19.1.0", "19.2.0"],
        "indicators": ["rsc_endpoints", "server_actions", "flight_protocol"],
        "references": ["https://react.dev/security"],
        "verified": False  # Not a real NVD CVE - theoretical attack vector
    },
    # Next.js vulnerabilities - REAL CVEs verified in NVD
    "CVE-2024-34350": {
        "description": "Next.js Server Actions redirect bypass",
        "severity": "HIGH",
        "cvss": 7.5,
        "affected_versions": ["13.0.0-14.1.0"],
        "indicators": ["server_actions", "redirect_detected"],
        "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-fr5h-rqp8-mj6g"],
        "verified": True
    },
    "CVE-2024-34351": {
        "description": "Next.js SSRF via Host header in Server Actions",
        "severity": "HIGH",
        "cvss": 7.5,
        "affected_versions": ["13.4.0-14.1.0"],
        "indicators": ["server_actions", "host_header_reflection"],
        "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-77r5-gw3j-2mpf"],
        "verified": True
    },
    "CVE-2024-39693": {
        "description": "Next.js cache poisoning via X-Forwarded-Host",
        "severity": "MEDIUM",
        "cvss": 6.1,
        "affected_versions": ["9.5.0-14.0.4"],
        "indicators": ["caching_headers", "x_forwarded_host"],
        "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-g77x-44xx-532m"],
        "verified": True
    },
    "CVE-2024-46982": {
        "description": "Next.js DoS via malformed URL in image optimization",
        "severity": "HIGH",
        "cvss": 7.5,
        "affected_versions": ["10.0.0-14.2.6"],
        "indicators": ["image_optimization", "next_image"],
        "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-gp8f-8m3g-qvj9"],
        "verified": True
    },
    # Source map exposure - CWE (weakness class, not specific CVE)
    "CWE-540": {
        "description": "Source code exposure via source maps",
        "severity": "MEDIUM",
        "cvss": 5.3,
        "affected_versions": ["*"],
        "indicators": ["source_maps_exposed"],
        "references": ["https://cwe.mitre.org/data/definitions/540.html"],
        "verified": True,  # CWE entry exists
        "is_cwe": True
    },
    # Information disclosure - CWE (weakness class, not specific CVE)
    "CWE-200": {
        "description": "Information disclosure via error messages",
        "severity": "MEDIUM",
        "cvss": 5.3,
        "affected_versions": ["*"],
        "indicators": ["config_leaked", "error_disclosure", "debug_mode"],
        "references": ["https://cwe.mitre.org/data/definitions/200.html"],
        "verified": True,  # CWE entry exists
        "is_cwe": True
    },
}

# Mapping of scan findings to CVE indicators
FINDING_TO_INDICATOR = {
    "RSC endpoints responding": "rsc_endpoints",
    "Server actions detected": "server_actions",
    "Flight protocol": "flight_protocol",
    "Source maps exposed": "source_maps_exposed",
    "Config info leaked": "config_leaked",
    "Error disclosure": "error_disclosure",
    "Boundary violations": "boundary_violations",
    "Route handlers wrapping RSC": "route_handlers_rsc",
    "Streaming responses": "streaming_responses",
    "Build manifest exposed": "build_manifest",
    "Package.json exposed": "package_json_exposed",
}


class CVECorrelator:
    """Correlates scan findings with known CVEs from NVD and local database"""

    def __init__(self, api_key: Optional[str] = None, cache_dir: str = ".cve_cache"):
        """
        Initialize CVE correlator

        Args:
            api_key: NVD API key (optional but recommended for higher rate limits)
            cache_dir: Directory to cache NVD responses
        """
        self.api_key = api_key or os.environ.get('NVD_API_KEY')
        self.cache_dir = cache_dir
        self.nvd_base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.rate_limit_delay = 0.6 if self.api_key else 6.0  # NVD rate limits
        self.last_request_time = 0

        # Create cache directory
        if not os.path.exists(cache_dir):
            os.makedirs(cache_dir)

    def _rate_limit(self):
        """Respect NVD API rate limits"""
        elapsed = time.time() - self.last_request_time
        if elapsed < self.rate_limit_delay:
            time.sleep(self.rate_limit_delay - elapsed)
        self.last_request_time = time.time()

    def _get_cache_path(self, query: str) -> str:
        """Get cache file path for a query"""
        safe_query = re.sub(r'[^\w\-]', '_', query)[:100]
        return os.path.join(self.cache_dir, f"{safe_query}.json")

    def _load_cache(self, query: str) -> Optional[Dict]:
        """Load cached response if valid (24 hour TTL)"""
        cache_path = self._get_cache_path(query)
        if os.path.exists(cache_path):
            try:
                with open(cache_path, 'r') as f:
                    cached = json.load(f)
                # Check TTL (24 hours)
                cached_time = datetime.fromisoformat(cached.get('cached_at', '2000-01-01'))
                if datetime.now() - cached_time < timedelta(hours=24):
                    return cached.get('data')
            except (json.JSONDecodeError, ValueError):
                pass
        return None

    def _save_cache(self, query: str, data: Dict):
        """Save response to cache"""
        cache_path = self._get_cache_path(query)
        try:
            with open(cache_path, 'w') as f:
                json.dump({
                    'cached_at': datetime.now().isoformat(),
                    'data': data
                }, f)
        except IOError:
            pass  # Cache write failure is non-fatal

    def query_nvd(self, keyword: str, max_results: int = 10) -> List[Dict]:
        """
        Query NVD API for CVEs matching keyword

        Args:
            keyword: Search keyword (e.g., "Next.js", "React")
            max_results: Maximum number of results to return

        Returns:
            List of CVE dictionaries
        """
        # Check cache first
        cached = self._load_cache(keyword)
        if cached:
            return cached[:max_results]

        self._rate_limit()

        headers = {}
        if self.api_key:
            headers['apiKey'] = self.api_key

        params = {
            'keywordSearch': keyword,
            'resultsPerPage': max_results
        }

        try:
            response = requests.get(
                self.nvd_base_url,
                headers=headers,
                params=params,
                timeout=30
            )

            if response.status_code == 200:
                data = response.json()
                cves = []
                for vuln in data.get('vulnerabilities', []):
                    cve = vuln.get('cve', {})
                    cve_id = cve.get('id', '')

                    # Extract CVSS score
                    cvss_score = None
                    cvss_data = cve.get('metrics', {})
                    if 'cvssMetricV31' in cvss_data:
                        cvss_score = cvss_data['cvssMetricV31'][0].get('cvssData', {}).get('baseScore')
                    elif 'cvssMetricV30' in cvss_data:
                        cvss_score = cvss_data['cvssMetricV30'][0].get('cvssData', {}).get('baseScore')
                    elif 'cvssMetricV2' in cvss_data:
                        cvss_score = cvss_data['cvssMetricV2'][0].get('cvssData', {}).get('baseScore')

                    # Extract description
                    descriptions = cve.get('descriptions', [])
                    description = next(
                        (d['value'] for d in descriptions if d.get('lang') == 'en'),
                        'No description available'
                    )

                    cves.append({
                        'id': cve_id,
                        'description': description[:200] + '...' if len(description) > 200 else description,
                        'cvss': cvss_score,
                        'severity': self._cvss_to_severity(cvss_score),
                        'published': cve.get('published', ''),
                        'references': [ref.get('url') for ref in cve.get('references', [])[:3]]
                    })

                # Cache results
                self._save_cache(keyword, cves)
                return cves

            elif response.status_code == 403:
                print("[WARN] NVD API rate limit exceeded, using local database")
                return []
            else:
                print(f"[WARN] NVD API error: {response.status_code}")
                return []

        except requests.exceptions.RequestException as e:
            print(f"[WARN] NVD API request failed: {e}")
            return []

    def _cvss_to_severity(self, score: Optional[float]) -> str:
        """Convert CVSS score to severity string"""
        if score is None:
            return "UNKNOWN"
        if score >= 9.0:
            return "CRITICAL"
        elif score >= 7.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        elif score >= 0.1:
            return "LOW"
        return "NONE"

    def correlate_findings(self, scan_result: Dict) -> List[Dict]:
        """
        Correlate scan findings with known CVEs

        Args:
            scan_result: Single target scan result from react_scanner_proxy.py

        Returns:
            List of correlated CVEs with relevance scores
        """
        correlated_cves = []

        # Extract indicators from scan result
        detected_indicators = set()

        # Check score factors
        for factor in scan_result.get('score_factors', []):
            for finding, indicator in FINDING_TO_INDICATOR.items():
                if finding.lower() in factor.lower():
                    detected_indicators.add(indicator)

        # Check specific fields
        if scan_result.get('rsc_endpoints'):
            detected_indicators.add('rsc_endpoints')
        if scan_result.get('server_actions'):
            detected_indicators.add('server_actions')
        if scan_result.get('source_maps'):
            detected_indicators.add('source_maps_exposed')
        if scan_result.get('flight_data'):
            detected_indicators.add('flight_protocol')

        # Extract version info
        detected_version = scan_result.get('react_version') or scan_result.get('nextjs_version')

        # Match against known CVEs
        for cve_id, cve_data in KNOWN_CVES.items():
            cve_indicators = set(cve_data.get('indicators', []))
            matching_indicators = detected_indicators.intersection(cve_indicators)

            if matching_indicators:
                relevance = len(matching_indicators) / len(cve_indicators) * 100

                # Check version match
                version_match = False
                if detected_version:
                    for affected in cve_data.get('affected_versions', []):
                        if affected == '*' or detected_version.startswith(affected.split('-')[0]):
                            version_match = True
                            relevance = min(relevance + 20, 100)
                            break

                correlated_cves.append({
                    'id': cve_id,
                    'description': cve_data['description'],
                    'severity': cve_data['severity'],
                    'cvss': cve_data.get('cvss'),
                    'relevance': round(relevance, 1),
                    'matching_indicators': list(matching_indicators),
                    'version_match': version_match,
                    'references': cve_data.get('references', [])
                })

        # Sort by relevance and severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'UNKNOWN': 4}
        correlated_cves.sort(key=lambda x: (severity_order.get(x['severity'], 5), -x['relevance']))

        return correlated_cves

    def enrich_with_nvd(self, scan_result: Dict) -> List[Dict]:
        """
        Enrich findings by querying NVD for related CVEs

        Args:
            scan_result: Single target scan result

        Returns:
            List of CVEs from NVD query
        """
        nvd_cves = []

        # Query based on detected technologies
        keywords = []
        if scan_result.get('react_version'):
            keywords.append(f"React {scan_result['react_version']}")
        if scan_result.get('nextjs_version'):
            keywords.append(f"Next.js {scan_result['nextjs_version']}")
        if scan_result.get('rsc_endpoints'):
            keywords.append("React Server Components")

        # Default queries
        if not keywords:
            keywords = ["Next.js", "React"]

        for keyword in keywords[:2]:  # Limit to 2 queries to respect rate limits
            results = self.query_nvd(keyword, max_results=5)
            nvd_cves.extend(results)

        # Deduplicate by CVE ID
        seen = set()
        unique_cves = []
        for cve in nvd_cves:
            if cve['id'] not in seen:
                seen.add(cve['id'])
                unique_cves.append(cve)

        return unique_cves

    def query_nvd_for_os(self, os_type: str, os_info: Dict) -> List[Dict]:
        """
        Query NVD for OS-specific vulnerabilities

        Args:
            os_type: 'windows' or 'linux'
            os_info: OS detection information with version details

        Returns:
            List of OS-related CVEs from NVD
        """
        os_cves = []
        keywords = []

        # Build search keywords based on OS type and version
        if os_type == 'windows':
            keywords.append("Windows Server")
            os_version = os_info.get('version', '')
            if os_version:
                # Extract year from version like "Windows Server 2019"
                year_match = re.search(r'(\d{4})', os_version)
                if year_match:
                    year = year_match.group(1)
                    keywords.append(f"Windows Server {year}")
                keywords.append("Microsoft Windows")
            else:
                keywords.append("Microsoft Windows")
        
        elif os_type == 'linux':
            os_version = os_info.get('version', '')
            if os_version:
                # Extract distribution and version
                if 'Ubuntu' in os_version:
                    ubuntu_match = re.search(r'Ubuntu\s+(\d+\.\d+)', os_version)
                    if ubuntu_match:
                        keywords.append(f"Ubuntu {ubuntu_match.group(1)}")
                    keywords.append("Ubuntu")
                elif 'Debian' in os_version:
                    debian_match = re.search(r'Debian\s+(\d+)', os_version)
                    if debian_match:
                        keywords.append(f"Debian {debian_match.group(1)}")
                    keywords.append("Debian")
                elif 'CentOS' in os_version:
                    centos_match = re.search(r'CentOS\s+(\d+)', os_version)
                    if centos_match:
                        keywords.append(f"CentOS {centos_match.group(1)}")
                    keywords.append("CentOS")
            keywords.append("Linux kernel")

        # Query NVD for each keyword (limit to 2 to respect rate limits)
        for keyword in keywords[:2]:
            results = self.query_nvd(keyword, max_results=10)
            os_cves.extend(results)

        # Deduplicate by CVE ID
        seen = set()
        unique_cves = []
        for cve in os_cves:
            if cve['id'] not in seen:
                seen.add(cve['id'])
                unique_cves.append(cve)

        return unique_cves

    def generate_enriched_report(self, scan_results: List[Dict],
                                  query_nvd: bool = True) -> Dict:
        """
        Generate enriched report with CVE correlations

        Args:
            scan_results: List of scan results from react_scanner_proxy.py
            query_nvd: Whether to query NVD API (requires API key for best results)

        Returns:
            Enriched report dictionary
        """
        enriched_results = []
        all_cves = {}
        
        # OS counting and version tracking
        os_counts = {'windows': 0, 'linux': 0, 'unknown': 0}
        os_versions = {'windows': set(), 'linux': set()}
        os_cves = []  # OS-specific CVEs from NVD

        for result in scan_results:
            if not result.get('vulnerable'):
                continue

            enriched = result.copy()

            # Count OS types
            os_info = result.get('os_detected') or result.get('rce_test', {}).get('os_detected', {})
            os_type = os_info.get('os', 'unknown')
            if os_type in os_counts:
                os_counts[os_type] += 1
                
                # Track OS versions
                os_version = os_info.get('version')
                if os_version:
                    os_versions[os_type].add(os_version)

            # Correlate with known CVEs
            correlated = self.correlate_findings(result)
            enriched['correlated_cves'] = correlated

            # Track all CVEs
            for cve in correlated:
                if cve['id'] not in all_cves:
                    all_cves[cve['id']] = {
                        **cve,
                        'affected_targets': []
                    }
                all_cves[cve['id']]['affected_targets'].append(result.get('url'))

            # Query NVD if enabled
            if query_nvd and self.api_key:
                nvd_results = self.enrich_with_nvd(result)
                enriched['nvd_cves'] = nvd_results
                
                # Query NVD for OS-specific vulnerabilities
                if os_type != 'unknown':
                    os_nvd_cves = self.query_nvd_for_os(os_type, os_info)
                    if os_nvd_cves:
                        os_cves.extend(os_nvd_cves)

            enriched_results.append(enriched)
        
        # Deduplicate OS CVEs
        seen_os_cve_ids = set()
        unique_os_cves = []
        for cve in os_cves:
            if cve['id'] not in seen_os_cve_ids:
                seen_os_cve_ids.add(cve['id'])
                unique_os_cves.append(cve)

        return {
            'generated_at': datetime.now().isoformat(),
            'total_vulnerable': len(enriched_results),
            'cve_summary': list(all_cves.values()),
            'os_statistics': {
                'counts': os_counts,
                'versions': {k: list(v) for k, v in os_versions.items()},
                'os_specific_cves': unique_os_cves[:20]  # Limit to top 20
            },
            'enriched_results': enriched_results
        }


def main():
    """CLI interface for CVE correlator"""
    import argparse

    parser = argparse.ArgumentParser(
        description='CVE Correlator for React2Shell Scanner'
    )
    parser.add_argument('-i', '--input', required=True,
                       help='Input JSON file from react_scanner_proxy.py')
    parser.add_argument('-o', '--output',
                       help='Output file for enriched results')
    parser.add_argument('--nvd', action='store_true',
                       help='Query NVD API for additional CVEs')
    parser.add_argument('--api-key',
                       help='NVD API key (or set NVD_API_KEY env var)')

    args = parser.parse_args()

    # Load scan results
    with open(args.input, 'r') as f:
        scan_results = json.load(f)

    # Ensure it's a list
    if isinstance(scan_results, dict):
        scan_results = [scan_results]

    # Initialize correlator
    correlator = CVECorrelator(api_key=args.api_key)

    # Generate enriched report
    print(f"[*] Correlating {len(scan_results)} scan results with CVE database...")
    report = correlator.generate_enriched_report(scan_results, query_nvd=args.nvd)

    # Print summary
    print(f"\n{'='*60}")
    print("CVE CORRELATION SUMMARY")
    print(f"{'='*60}")
    print(f"Vulnerable Targets: {report['total_vulnerable']}")
    print(f"Related CVEs Found: {len(report['cve_summary'])}")
    
    # Print OS statistics
    if 'os_statistics' in report:
        os_stats = report['os_statistics']
        print(f"\nOS Fingerprinting Statistics:")
        print(f"  Windows: {os_stats['counts']['windows']}")
        print(f"  Linux: {os_stats['counts']['linux']}")
        print(f"  Unknown: {os_stats['counts']['unknown']}")
        
        if os_stats['versions']['windows']:
            print(f"  Windows Versions Detected: {', '.join(os_stats['versions']['windows'][:5])}")
        if os_stats['versions']['linux']:
            print(f"  Linux Versions Detected: {', '.join(os_stats['versions']['linux'][:5])}")
        
        if os_stats['os_specific_cves']:
            print(f"\nOS-Specific CVEs Found: {len(os_stats['os_specific_cves'])}")
            for cve in os_stats['os_specific_cves'][:5]:
                print(f"  [{cve['severity']}] {cve['id']} - {cve['description'][:60]}...")

    # Clarify CVE sources
    local_cves = [c for c in report['cve_summary'] if c['id'] in KNOWN_CVES]
    cwe_entries = [c for c in report['cve_summary'] if c['id'].startswith('CWE-')]
    real_cves = [c for c in local_cves if c['id'].startswith('CVE-')]

    print(f"\nCVE Sources:")
    print(f"  - Local database matches: {len(real_cves)} CVEs, {len(cwe_entries)} CWEs")
    if args.nvd and correlator.api_key:
        print(f"  - NVD API: queried (results in enriched_results)")
    else:
        print(f"  - NVD API: not queried (use --nvd with API key for live lookup)")
    print(f"\n  Legend: [NVD✓]=verified in NVD, [HYPO]=hypothetical, [CWE]=weakness class")

    if report['cve_summary']:
        print(f"\nTop CVEs by Severity:")
        for cve in report['cve_summary'][:5]:
            affected_count = len(cve.get('affected_targets', []))
            cve_id = cve['id']
            cve_info = KNOWN_CVES.get(cve_id, {})
            verified = cve_info.get('verified', False)
            is_cwe = cve_info.get('is_cwe', False)

            # Status indicator
            if is_cwe:
                status = "[CWE]"
            elif verified:
                status = "[NVD✓]"
            else:
                status = "[HYPO]"  # Hypothetical

            print(f"  [{cve['severity']}] {cve_id} {status} - {affected_count} target(s)")
            print(f"       {cve['description'][:60]}...")

        # Show relevance breakdown for transparency
        print(f"\n{'='*60}")
        print("RELEVANCE BREAKDOWN (do findings match CVE indicators?)")
        print(f"{'='*60}")
        for cve in report['cve_summary'][:5]:
            cve_id = cve['id']
            # Get relevance scores for each target from enriched_results
            relevance_scores = []
            for result in report['enriched_results']:
                for corr_cve in result.get('correlated_cves', []):
                    if corr_cve['id'] == cve_id:
                        relevance_scores.append({
                            'url': result.get('url', 'unknown')[:50],
                            'relevance': corr_cve.get('relevance', 0),
                            'indicators': corr_cve.get('matching_indicators', []),
                            'version_match': corr_cve.get('version_match', False),
                            'confidence': result.get('confidence', 'unknown')
                        })

            if relevance_scores:
                # Count by relevance tier
                high_rel = [s for s in relevance_scores if s['relevance'] >= 66]
                med_rel = [s for s in relevance_scores if 33 <= s['relevance'] < 66]
                low_rel = [s for s in relevance_scores if s['relevance'] < 33]

                print(f"\n  {cve_id} ({cve['severity']}):")
                print(f"    Required indicators: {KNOWN_CVES.get(cve_id, {}).get('indicators', ['N/A'])}")
                print(f"    Breakdown: {len(high_rel)} strong (66%+), {len(med_rel)} partial (33-66%), {len(low_rel)} weak (<33%)")

                # Show top matches with their actual indicators
                sorted_scores = sorted(relevance_scores, key=lambda x: -x['relevance'])
                print(f"    Top matches:")
                for score in sorted_scores[:3]:
                    version_tag = " [VER✓]" if score['version_match'] else ""
                    conf_tag = f"[{score['confidence'].upper()}]" if score['confidence'] != 'unknown' else ""
                    print(f"      {score['relevance']:5.1f}% {conf_tag} - matched: {score['indicators']}{version_tag}")
                    print(f"             {score['url']}")

    # Save output
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"\n[+] Enriched report saved to: {args.output}")
    else:
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
