"""
Tracking utilities for dead hosts and other state
"""

import re
import threading
from typing import Set, Dict, Optional

# Import from scanner constants to avoid duplication
try:
    from ..scanner.constants import INTERNAL_DOMAIN_PATTERNS
except ImportError:
    # Fallback if import fails (e.g., when used standalone)
    INTERNAL_DOMAIN_PATTERNS = [
        r'\.test\.',
        r'\.internal\.',
        r'\.corp\.',
        r'\.local\.',
        r'\.dev\.',
        r'\.staging\.',
        r'\.stage\.',
        r'\.uat\.',
        r'\.qa\.',
        r'\.preprod\.',
        r'-test\.',
        r'-dev\.',
        r'-staging\.',
        r'-internal\.',
        r'\.localhost',
        r'\.localdomain',
    ]


class DeadHostTracker:
    """
    Thread-safe tracker for dead hosts

    Tracks hosts that are consistently failing to avoid retrying
    """

    def __init__(self, max_size: int = 1000):
        """
        Initialize dead host tracker

        Args:
            max_size: Maximum number of hosts to track
        """
        self.dead_hosts: Set[str] = set()
        self.dead_host_reasons: Dict[str, str] = {}  # host -> reason mapping
        self.internal_hosts: Set[str] = set()
        self.proxy_blocked_hosts: Dict[str, str] = {}  # host -> reason mapping
        self.app_blocked_hosts: Dict[str, int] = {}    # host -> status_code
        self._lock = threading.Lock()
        self.max_size = max_size

    def is_dead(self, host: str) -> bool:
        """
        Check if host is marked as dead

        Args:
            host: Hostname or IP address

        Returns:
            True if host is dead
        """
        with self._lock:
            return host in self.dead_hosts

    def mark_dead(self, host: str, reason: str = "unknown") -> None:
        """
        Mark host as dead

        Args:
            host: Hostname or IP address
            reason: Reason for marking as dead (e.g., 'CONNECTION_REFUSED', 'DNS_FAILED')
        """
        with self._lock:
            if len(self.dead_hosts) >= self.max_size:
                # Remove oldest entries - clear both sets
                self.dead_hosts.clear()
                self.dead_host_reasons.clear()
            self.dead_hosts.add(host)
            self.dead_host_reasons[host] = reason

    def get_dead_reason(self, host: str) -> Optional[str]:
        """
        Get the reason a host was marked as dead

        Args:
            host: Hostname or IP address

        Returns:
            Reason string or None if not tracked
        """
        with self._lock:
            return self.dead_host_reasons.get(host)
    
    def is_internal(self, host: str) -> bool:
        """
        Check if host matches internal domain patterns
        
        Args:
            host: Hostname to check
            
        Returns:
            True if host matches internal patterns
        """
        with self._lock:
            if host in self.internal_hosts:
                return True
        
        # Check against patterns
        for pattern in INTERNAL_DOMAIN_PATTERNS:
            if re.search(pattern, host, re.IGNORECASE):
                with self._lock:
                    self.internal_hosts.add(host)
                return True
        return False
    
    def mark_proxy_blocked(self, host: str, reason: str = "client_connect_forbidden_host") -> None:
        """
        Mark a host as blocked at proxy level (Webshare/proxy service block)
        
        Args:
            host: Hostname or IP address
            reason: Reason for proxy block
        """
        with self._lock:
            self.proxy_blocked_hosts[host] = reason
            self.dead_hosts.add(host)  # Also mark as dead to skip future requests
    
    def mark_app_blocked(self, host: str, status_code: int = 403) -> None:
        """
        Mark a host as blocked at application level (target returns 401/403)
        
        Args:
            host: Hostname or IP address
            status_code: HTTP status code received
        """
        with self._lock:
            self.app_blocked_hosts[host] = status_code
    
    def is_proxy_blocked(self, host: str) -> bool:
        """
        Check if host is blocked at proxy level
        
        Args:
            host: Hostname or IP address
            
        Returns:
            True if host is proxy-blocked
        """
        with self._lock:
            return host in self.proxy_blocked_hosts
    
    def get_stats(self) -> Dict[str, int]:
        """
        Get tracking statistics
        
        Returns:
            Dictionary with statistics
        """
        with self._lock:
            return {
                'dead_hosts': len(self.dead_hosts),
                'internal_hosts': len(self.internal_hosts),
                'proxy_blocked_hosts': len(self.proxy_blocked_hosts),
                'app_blocked_hosts': len(self.app_blocked_hosts)
            }
    
    def get_proxy_blocked_summary(self) -> Dict[str, str]:
        """
        Get summary of proxy-blocked hosts with reasons
        
        Returns:
            Dictionary mapping host to reason
        """
        with self._lock:
            return dict(self.proxy_blocked_hosts)
    
    def get_app_blocked_summary(self) -> Dict[str, int]:
        """
        Get summary of application-blocked hosts
        
        Returns:
            Dictionary mapping host to status code
        """
        with self._lock:
            return dict(self.app_blocked_hosts)
    
    def clear(self) -> None:
        """Clear all dead host entries"""
        with self._lock:
            self.dead_hosts.clear()
            self.internal_hosts.clear()
            self.proxy_blocked_hosts.clear()
            self.app_blocked_hosts.clear()


class RequestCounter:
    """Thread-safe request counter"""
    
    def __init__(self):
        self._count = 0
        self._lock = threading.Lock()
    
    def increment(self) -> int:
        """Increment counter and return new value"""
        with self._lock:
            self._count += 1
            return self._count
    
    def get(self) -> int:
        """Get current count"""
        with self._lock:
            return self._count
    
    def reset(self) -> None:
        """Reset counter to zero"""
        with self._lock:
            self._count = 0

