"""
OS fingerprinting for React2Shell scanner
"""

import re
from typing import Dict, Any, Optional
from urllib.parse import urlparse


class OSFingerprinter:
    """Fingerprint target OS based on response characteristics"""
    
    def __init__(self):
        """Initialize OS fingerprinter"""
        self.os_fingerprints: Dict[str, Dict[str, Any]] = {}
    
    def fingerprint(
        self,
        url: str,
        response: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None
    ) -> Dict[str, Any]:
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
        self.os_fingerprints[host] = result
        
        return result

