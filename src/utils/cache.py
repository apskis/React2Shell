"""
Caching utilities for scanner responses
"""

import threading
from typing import Optional, Dict, Any


class ResponseCache:
    """
    Thread-safe response cache
    
    Caches responses to reduce bandwidth usage
    """
    
    def __init__(self, max_size: int = 1000):
        """
        Initialize response cache
        
        Args:
            max_size: Maximum number of cached responses
        """
        self.cache: Dict[str, Dict[str, Any]] = {}
        self.max_size = max_size
        self._lock = threading.Lock()
    
    def get(self, url: str) -> Optional[Dict[str, Any]]:
        """
        Get cached response if available
        
        Args:
            url: Cache key (typically URL)
            
        Returns:
            Cached response or None
        """
        with self._lock:
            return self.cache.get(url)
    
    def set(self, url: str, data: Dict[str, Any]) -> None:
        """
        Cache a response
        
        Args:
            url: Cache key (typically URL)
            data: Response data to cache
        """
        with self._lock:
            # Simple LRU: remove oldest if at capacity
            if len(self.cache) >= self.max_size:
                oldest_key = next(iter(self.cache))
                del self.cache[oldest_key]
            self.cache[url] = data
    
    def has(self, url: str) -> bool:
        """
        Check if URL is cached
        
        Args:
            url: URL to check
            
        Returns:
            True if URL is cached
        """
        with self._lock:
            return url in self.cache
    
    def clear(self) -> None:
        """Clear all cached responses"""
        with self._lock:
            self.cache.clear()

