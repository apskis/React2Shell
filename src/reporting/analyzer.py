"""
Result analyzer for React2Shell scanner
Analyzes scan results and generates statistics
"""

from typing import Dict, List
from collections import defaultdict


class ResultAnalyzer:
    """Analyzes scan results and generates statistics"""
    
    def analyze(self, results: List[Dict]) -> Dict:
        """
        Analyze scan results and generate statistics
        
        Args:
            results: List of scan result dictionaries
            
        Returns:
            Analysis dictionary with statistics
        """
        analysis = {
            'total_targets': len(results),
            'vulnerable_count': 0,
            'high_confidence': 0,
            'medium_confidence': 0,
            'low_confidence': 0,
            'rce_confirmed': 0,
            'waf_protected': 0,
            'waf_types': defaultdict(int),
            'cloud_providers': defaultdict(int),
            'os_types': defaultdict(int),
            'bypass_statistics': {
                'waf_bypass_blocks': 0,
                'auth_bypass_blocks': 0,
                'auth_bypass_attempts': 0,
                'auth_bypass_successes': 0,
            }
        }
        
        for result in results:
            if result.get('vulnerable'):
                analysis['vulnerable_count'] += 1
                
                confidence = result.get('confidence', 'unknown')
                if confidence == 'high':
                    analysis['high_confidence'] += 1
                elif confidence == 'medium':
                    analysis['medium_confidence'] += 1
                elif confidence == 'low':
                    analysis['low_confidence'] += 1
            
            if result.get('rce_confirmed'):
                analysis['rce_confirmed'] += 1
            
            # WAF statistics
            waf_info = result.get('waf_protection', {})
            if waf_info.get('protected'):
                analysis['waf_protected'] += 1
                waf_type = waf_info.get('waf_type')
                if waf_type:
                    analysis['waf_types'][waf_type] += 1
            
            # Cloud provider statistics
            cloud_info = result.get('cloud_provider', {})
            provider = cloud_info.get('provider')
            if provider:
                analysis['cloud_providers'][provider] += 1
            
            # OS statistics
            os_info = result.get('os_info', {})
            os_type = os_info.get('os', 'unknown')
            analysis['os_types'][os_type] += 1
            
            # Bypass statistics
            if result.get('waf_bypass', {}).get('blocked'):
                analysis['bypass_statistics']['waf_bypass_blocks'] += 1
            
            auth_bypass = result.get('auth_bypass', {})
            if auth_bypass.get('tested'):
                analysis['bypass_statistics']['auth_bypass_attempts'] += auth_bypass.get('total_bypasses_attempted', 0)
                analysis['bypass_statistics']['auth_bypass_successes'] += auth_bypass.get('successful_bypass_count', 0)
                if auth_bypass.get('total_bypasses_attempted', 0) > 0 and auth_bypass.get('successful_bypass_count', 0) == 0:
                    analysis['bypass_statistics']['auth_bypass_blocks'] += 1
        
        return analysis
    
    def filter_by_confidence(self, results: List[Dict], min_confidence: str = 'high') -> List[Dict]:
        """
        Filter results by minimum confidence level
        
        Args:
            results: List of scan result dictionaries
            min_confidence: Minimum confidence level ('high', 'medium', 'low', 'all')
            
        Returns:
            Filtered list of results
        """
        if min_confidence == 'all':
            return results
        
        confidence_levels = {
            'high': ['high'],
            'medium': ['high', 'medium'],
            'low': ['high', 'medium', 'low']
        }
        
        allowed = confidence_levels.get(min_confidence, ['high'])
        return [r for r in results if r.get('confidence') in allowed]
    
    def filter_vulnerable(self, results: List[Dict]) -> List[Dict]:
        """
        Filter only vulnerable results
        
        Args:
            results: List of scan result dictionaries
            
        Returns:
            Filtered list of vulnerable results
        """
        return [r for r in results if r.get('vulnerable')]

