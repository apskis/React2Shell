"""Core scanner functionality for React2Shell vulnerability detection"""

from .proxy_manager import ProxyManager
from .payloads import PayloadTester
from .os_fingerprint import OSFingerprinter
from .waf_detector import WAFDetector
from .client import HTTPClient
from .detector import VulnerabilityDetector
from .scanner import ReactScanner
from .auth_bypass import generate_auth_bypass_attempts
from .custom_rules import CustomRulesLoader, create_example_rules_file
from .constants import (
    INTERNAL_DOMAIN_PATTERNS,
    FLIGHT_PROTOCOL_PATTERNS,
    RSC_ENDPOINTS,
    VULNERABLE_REACT_VERSIONS,
    RSC_FRAMEWORK_PATTERNS,
)

__all__ = [
    'ReactScanner',
    'ProxyManager',
    'PayloadTester',
    'OSFingerprinter',
    'WAFDetector',
    'HTTPClient',
    'VulnerabilityDetector',
    'generate_auth_bypass_attempts',
    'CustomRulesLoader',
    'create_example_rules_file',
    'INTERNAL_DOMAIN_PATTERNS',
    'FLIGHT_PROTOCOL_PATTERNS',
    'RSC_ENDPOINTS',
    'VULNERABLE_REACT_VERSIONS',
    'RSC_FRAMEWORK_PATTERNS',
]

