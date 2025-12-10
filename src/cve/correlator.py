"""
CVE correlator for React2Shell scanner
Correlates scan findings with known CVEs from local database and NVD
"""

import re
from typing import Dict, List, Optional

from .database import KNOWN_CVES, FINDING_TO_INDICATOR
from .nvd_client import NVDClient


class CVECorrelator:
    """Correlates scan findings with known CVEs"""
    
    def __init__(self, api_key: Optional[str] = None, cache_dir: str = ".cve_cache"):
        """
        Initialize CVE correlator
        
        Args:
            api_key: NVD API key (optional)
            cache_dir: Directory to cache NVD responses
        """
        self.nvd_client = NVDClient(api_key=api_key, cache_dir=cache_dir)
    
    def correlate_findings(self, scan_result: Dict) -> List[Dict]:
        """
        Correlate scan findings with known CVEs
        
        Args:
            scan_result: Single target scan result
            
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
        if scan_result.get('endpoints'):
            detected_indicators.add('rsc_endpoints')
        if scan_result.get('server_actions', {}).get('detected'):
            detected_indicators.add('server_actions')
        if scan_result.get('sourcemaps', {}).get('exposed'):
            detected_indicators.add('source_maps_exposed')
        if any(e.get('flight_protocol') for e in scan_result.get('endpoints', [])):
            detected_indicators.add('flight_protocol')
        
        # Extract version info
        findings = scan_result.get('findings', {})
        package_info = scan_result.get('package_info', {})
        detected_version = (
            findings.get('react_version') or 
            package_info.get('react_version') or
            scan_result.get('react_version')
        )
        
        # Match against known CVEs
        for cve_id, cve_data in KNOWN_CVES.items():
            cve_indicators = set(cve_data.get('indicators', []))
            matching_indicators = detected_indicators.intersection(cve_indicators)
            
            if matching_indicators:
                # Prevent division by zero
                if len(cve_indicators) == 0:
                    relevance = 0
                else:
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
                    'references': cve_data.get('references', []),
                    'verified': cve_data.get('verified', False)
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
        findings = scan_result.get('findings', {})
        package_info = scan_result.get('package_info', {})
        
        react_version = findings.get('react_version') or package_info.get('react_version')
        next_version = package_info.get('next_version')
        
        if react_version:
            keywords.append(f"React {react_version}")
        if next_version:
            keywords.append(f"Next.js {next_version}")
        if scan_result.get('endpoints'):
            keywords.append("React Server Components")
        
        # Default queries
        if not keywords:
            keywords = ["Next.js", "React"]
        
        for keyword in keywords[:2]:  # Limit to 2 queries
            results = self.nvd_client.query(keyword, max_results=5)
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
        
        # Query NVD for each keyword (limit to 2)
        for keyword in keywords[:2]:
            results = self.nvd_client.query(keyword, max_results=10)
            os_cves.extend(results)
        
        # Deduplicate by CVE ID
        seen = set()
        unique_cves = []
        for cve in os_cves:
            if cve['id'] not in seen:
                seen.add(cve['id'])
                unique_cves.append(cve)
        
        return unique_cves

