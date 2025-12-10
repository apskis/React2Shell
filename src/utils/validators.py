"""
Input validation utilities
"""

import re
from urllib.parse import urlparse
from typing import Optional


def validate_url(url: str) -> bool:
    """
    Validate URL format
    
    Args:
        url: URL to validate
        
    Returns:
        True if valid, False otherwise
    """
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


def validate_proxy_url(proxy_url: str) -> bool:
    """
    Validate proxy URL format
    
    Args:
        proxy_url: Proxy URL to validate
        
    Returns:
        True if valid, False otherwise
    """
    try:
        result = urlparse(proxy_url)
        return result.scheme in ('http', 'https', 'socks4', 'socks5')
    except Exception:
        return False


def mask_credentials(url: str) -> str:
    """
    Mask credentials in URL for display
    
    Args:
        url: URL with potential credentials
        
    Returns:
        URL with masked credentials
    """
    pattern = r'://([^:]+):([^@]+)@'
    return re.sub(pattern, r'://****:****@', url)


def mask_api_key(api_key: Optional[str]) -> str:
    """
    Mask API key for display (show first 4 and last 4 chars)
    
    Args:
        api_key: API key to mask
        
    Returns:
        Masked API key string
    """
    if not api_key:
        return "not set"
    if len(api_key) <= 8:
        return "****"
    return f"{api_key[:4]}****{api_key[-4:]}"

