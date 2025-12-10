"""
Configuration management for React2Shell scanner
"""

import os
from typing import Optional
from dataclasses import dataclass


@dataclass
class Config:
    """Application configuration"""
    
    # Proxy settings
    proxy_url: Optional[str] = None
    proxy_file: Optional[str] = None
    proxy_list: Optional[list] = None
    
    # Scanner settings
    timeout: int = 20
    threads: int = 5
    delay: float = 1.0
    random_delay: bool = True
    verify_ssl: bool = False
    ca_cert: Optional[str] = None
    
    # Feature flags
    skip_internal: bool = True
    enable_cache: bool = True
    enable_auth_bypass: bool = True
    enable_payload_test: bool = True
    enable_waf_bypass: bool = True
    enable_cve_correlation: bool = True
    safe_mode: bool = False
    
    # RCE testing
    callback_url: Optional[str] = None

    # CVE correlation
    nvd_api_key: Optional[str] = None

    # AI-enhanced reports
    anthropic_api_key: Optional[str] = None

    # Researcher info
    researcher: Optional[str] = None
    
    # Logging
    verbose: bool = False
    log_file: Optional[str] = None
    
    @classmethod
    def from_env(cls) -> 'Config':
        """Create config from environment variables"""
        return cls(
            proxy_url=os.environ.get('PROXY'),
            callback_url=os.environ.get('CALLBACK_URL'),
            nvd_api_key=os.environ.get('NVD_API_KEY'),
            anthropic_api_key=os.environ.get('ANTHROPIC_API_KEY'),
        )
    
    def merge_with(self, **kwargs) -> 'Config':
        """Create new config with updated values"""
        new_config = Config(**self.__dict__)
        for key, value in kwargs.items():
            if hasattr(new_config, key):
                setattr(new_config, key, value)
        return new_config


def get_config(**overrides) -> Config:
    """
    Get configuration from environment and overrides
    
    Args:
        **overrides: Configuration overrides
        
    Returns:
        Config instance
    """
    config = Config.from_env()
    if overrides:
        config = config.merge_with(**overrides)
    return config

