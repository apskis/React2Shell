"""
Caching utilities for scanner responses
"""

import threading
from collections import OrderedDict
from typing import Optional, Dict, Any


class ResponseCache:
    """
    Thread-safe response cache with LRU eviction

    Caches HTTP responses to reduce bandwidth usage.
    Accepts any type of response data (Response objects, dicts, etc.)
    """

    def __init__(self, max_size: int = 1000):
        """
        Initialize response cache

        Args:
            max_size: Maximum number of cached responses
        """
        self.cache: OrderedDict[str, Any] = OrderedDict()
        self.max_size = max_size
        self._lock = threading.Lock()

    def get(self, url: str) -> Optional[Any]:
        """
        Get cached response if available (moves item to end for LRU)

        Args:
            url: Cache key (typically URL)

        Returns:
            Cached response or None
        """
        with self._lock:
            if url in self.cache:
                # Move to end to mark as recently used
                self.cache.move_to_end(url)
                return self.cache[url]
            return None

    def set(self, url: str, data: Any) -> None:
        """
        Cache a response

        Args:
            url: Cache key (typically URL)
            data: Response data to cache (Response object or any data)
        """
        with self._lock:
            # If key exists, update and move to end
            if url in self.cache:
                self.cache.move_to_end(url)
                self.cache[url] = data
                return

            # LRU eviction: remove least recently used (first item) if at capacity
            if len(self.cache) >= self.max_size:
                self.cache.popitem(last=False)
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

    def size(self) -> int:
        """
        Get current cache size

        Returns:
            Number of cached items
        """
        with self._lock:
            return len(self.cache)

