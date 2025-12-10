"""CVE correlation modules for React2Shell scanner"""

from .correlator import CVECorrelator
from .database import KNOWN_CVES, FINDING_TO_INDICATOR
from .nvd_client import NVDClient

__all__ = [
    'CVECorrelator',
    'KNOWN_CVES',
    'FINDING_TO_INDICATOR',
    'NVDClient',
]

