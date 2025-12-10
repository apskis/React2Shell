"""
WAF detection and fingerprinting for React2Shell scanner
"""

from typing import Dict, Any, Optional, Set, Callable
import requests


class WAFDetector:
    """Detects and fingerprints WAF protection"""

    def __init__(self):
        """Initialize WAF detector"""
        self._detected_wafs: Set[str] = set()  # Set of all detected WAF types

    def detect_waf_protection(
        self,
        url: str,
        response: Optional[requests.Response] = None,
        make_request_func: Optional[Callable[..., Optional[requests.Response]]] = None
    ) -> Dict[str, Any]:
        """
        Enhanced WAF fingerprinting - detects multiple WAF types and collects all detected WAFs
        
        Args:
            url: URL to test
            response: Optional existing response object
            make_request_func: Optional function to make requests if response not provided
            
        Returns:
            Dictionary with WAF detection results
        """
        waf_indicators = {
            'protected': False,
            'waf_type': None,
            'waf_types_detected': [],  # List of all detected WAFs
            'note': None
        }
        
        # Get response if not provided
        if not response and make_request_func:
            response = make_request_func(url)
        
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
        if ('cloudfront' in server_header or
            'x-amz-cf-id' in header_keys_lower or
            'x-amz-cf-pop' in header_keys_lower or
            'x-cache' in header_keys_lower and 'cloudfront' in headers.get('X-Cache', '').lower()):
            detected_wafs.append('AWS WAF')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'AWS WAF'
                waf_indicators['note'] = 'AWS WAF/CloudFront protection detected'
        
        # Google Cloud Armor detection
        if ('x-cloud-trace-context' in header_keys_lower or
            'google' in server_header or
            'gfe' in server_header):
            detected_wafs.append('Google Cloud Armor')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Google Cloud Armor'
                waf_indicators['note'] = 'Google Cloud Armor protection detected'
        
        # Sucuri detection
        if ('x-sucuri-id' in header_keys_lower or
            'x-sucuri-cache' in header_keys_lower or
            'sucuri' in server_header):
            detected_wafs.append('Sucuri')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Sucuri'
                waf_indicators['note'] = 'Sucuri WAF protection detected'
        
        # Fastly detection
        if ('fastly' in server_header or
            'x-fastly-request-id' in header_keys_lower or
            'x-served-by' in header_keys_lower):
            detected_wafs.append('Fastly')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Fastly'
                waf_indicators['note'] = 'Fastly WAF protection detected'
        
        # Imperva/Incapsula detection
        if ('incapsula' in server_header or
            'x-iinfo' in header_keys_lower or
            'visitor-id' in header_keys_lower):
            detected_wafs.append('Imperva')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Imperva'
                waf_indicators['note'] = 'Imperva/Incapsula WAF protection detected'
        
        # Barracuda detection
        if ('barracuda' in server_header or
            'barra' in server_header):
            detected_wafs.append('Barracuda')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Barracuda'
                waf_indicators['note'] = 'Barracuda WAF protection detected'
        
        # F5 BIG-IP detection
        if ('bigip' in server_header or
            'f5' in server_header or
            'x-f5-new-uri' in header_keys_lower):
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
            'modsecurity' in server_header):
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
        
        # Store all detected WAFs
        waf_indicators['waf_types_detected'] = detected_wafs
        
        # Track globally
        for waf_type in detected_wafs:
            self._detected_wafs.add(waf_type)
        
        return waf_indicators
    
    def detect_cloud_provider(
        self,
        url: str,
        response: Optional[requests.Response] = None,
        make_request_func: Optional[Callable[..., Optional[requests.Response]]] = None
    ) -> Dict[str, Any]:
        """
        Detect cloud provider (AWS, Google Cloud, Azure) with versioning information.
        
        Args:
            url: URL to test
            response: Optional existing response object
            make_request_func: Optional function to make requests if response not provided
            
        Returns:
            Dictionary with cloud provider detection results
        """
        cloud_info = {
            'provider': None,
            'providers_detected': [],  # List of all detected providers
            'version': None,
            'version_info': {},
            'confidence': 'low',
            'indicators': []
        }
        
        # Get response if not provided
        if not response and make_request_func:
            response = make_request_func(url)
        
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
            
            # Google Cloud Run detection
            if 'cloud-run' in all_headers_str or 'x-cloud-run' in header_keys_lower:
                gcp_indicators.append('Cloud Run')
                cloud_info['version_info']['service'] = 'Cloud Run'
            
            # Google Compute Engine (GCE) detection
            if 'gce' in all_headers_str or 'compute' in all_headers_str:
                gcp_indicators.append('Compute Engine')
                cloud_info['version_info']['service'] = 'Compute Engine'
            
            if not cloud_info['version_info'].get('service'):
                cloud_info['version_info']['service'] = 'Google Cloud Platform'
            
            if not cloud_info['provider']:
                cloud_info['provider'] = 'Google Cloud'
                cloud_info['confidence'] = 'high'
                cloud_info['indicators'] = gcp_indicators
        
        # Azure Detection
        azure_indicators = []
        
        if ('x-azure' in all_headers_str or
            'azure' in server_header or
            'x-ms-request-id' in header_keys_lower or
            'x-ms-version' in header_keys_lower):
            
            detected_providers.append('Azure')
            azure_indicators.append('Azure header detected')
            
            if not cloud_info['provider']:
                cloud_info['provider'] = 'Azure'
                cloud_info['confidence'] = 'high'
                cloud_info['indicators'] = azure_indicators
        
        # Additional cloud providers (detect but don't set as primary)
        if 'digitalocean' in server_header or 'do-spaces' in all_headers_str:
            detected_providers.append('DigitalOcean')
        
        if 'oracle' in server_header or 'oraclecloud' in all_headers_str:
            detected_providers.append('Oracle Cloud')
        
        if 'ibm' in server_header or 'bluemix' in all_headers_str:
            detected_providers.append('IBM Cloud')
        
        if 'alibaba' in server_header or 'aliyun' in all_headers_str:
            detected_providers.append('Alibaba Cloud')
        
        if 'tencent' in server_header or 'qcloud' in all_headers_str:
            detected_providers.append('Tencent Cloud')
        
        if 'vultr' in server_header:
            detected_providers.append('Vultr')
        
        if 'linode' in server_header:
            detected_providers.append('Linode')
        
        if 'hetzner' in server_header:
            detected_providers.append('Hetzner')
        
        if 'ovh' in server_header:
            detected_providers.append('OVH')
        
        if 'scaleway' in server_header:
            detected_providers.append('Scaleway')
        
        if 'vercel' in server_header or 'x-vercel' in header_keys_lower:
            detected_providers.append('Vercel')
        
        if 'netlify' in server_header or 'x-nf' in header_keys_lower:
            detected_providers.append('Netlify')
        
        if 'render' in server_header or 'x-render' in header_keys_lower:
            detected_providers.append('Render')
        
        if 'railway' in server_header or 'x-railway' in header_keys_lower:
            detected_providers.append('Railway')
        
        cloud_info['providers_detected'] = detected_providers
        
        return cloud_info
    
    def get_all_detected_wafs(self) -> Set[str]:
        """
        Get all WAF types detected across all targets
        
        Returns:
            Set of detected WAF type names
        """
        return self._detected_wafs.copy()

