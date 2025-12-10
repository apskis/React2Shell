"""
Network utility functions
"""

import socket
import requests
from typing import Optional


def get_public_ip(proxies: Optional[dict] = None, timeout: int = 5) -> str:
    """
    Get public IP address (through proxy if configured)
    
    Args:
        proxies: Optional proxy configuration
        timeout: Request timeout in seconds
        
    Returns:
        Public IP address or 'unknown'
    """
    try:
        response = requests.get(
            'https://api.ipify.org?format=json',
            timeout=timeout,
            proxies=proxies,
            verify=False
        )
        return response.json().get('ip', 'unknown')
    except (requests.RequestException, ValueError, KeyError):
        return 'unknown'


def get_local_ip() -> str:
    """
    Get local IP address
    
    Returns:
        Local IP address or 'unknown'
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return 'unknown'

