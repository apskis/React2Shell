"""
NVD API client for CVE lookups
"""

import os
import json
import time
import requests
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import re


# NVD API rate limit constants (requests per second)
NVD_RATE_LIMIT_WITH_KEY = 0.6  # ~50 requests/30 seconds with API key
NVD_RATE_LIMIT_NO_KEY = 6.0    # ~5 requests/30 seconds without API key
NVD_CACHE_TTL_HOURS = 24
NVD_REQUEST_TIMEOUT = 30


class NVDClient:
    """Client for querying NVD API"""
    
    def __init__(self, api_key: Optional[str] = None, cache_dir: str = ".cve_cache"):
        """
        Initialize NVD client
        
        Args:
            api_key: NVD API key (optional but recommended)
            cache_dir: Directory to cache NVD responses
        """
        self.api_key = api_key or os.environ.get('NVD_API_KEY')
        self.cache_dir = cache_dir
        self.nvd_base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.rate_limit_delay = NVD_RATE_LIMIT_WITH_KEY if self.api_key else NVD_RATE_LIMIT_NO_KEY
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
    
    def _load_cache(self, query: str) -> Optional[List[Dict]]:
        """Load cached response if valid (24 hour TTL)"""
        cache_path = self._get_cache_path(query)
        if os.path.exists(cache_path):
            try:
                with open(cache_path, 'r') as f:
                    cached = json.load(f)
                # Check TTL
                cached_time = datetime.fromisoformat(cached.get('cached_at', '2000-01-01'))
                if datetime.now() - cached_time < timedelta(hours=NVD_CACHE_TTL_HOURS):
                    return cached.get('data')
            except (json.JSONDecodeError, ValueError):
                pass
        return None
    
    def _save_cache(self, query: str, data: List[Dict]):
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
    
    def query(self, keyword: str, max_results: int = 10) -> List[Dict]:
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
                timeout=NVD_REQUEST_TIMEOUT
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
                return []  # Rate limit exceeded
            else:
                return []
        
        except requests.exceptions.RequestException:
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

