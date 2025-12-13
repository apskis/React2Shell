"""
Caching utilities for scanner responses
"""

import time
import threading
from collections import OrderedDict
from typing import Optional, Dict, Any, Tuple


class ResponseCache:
    """
    Thread-safe response cache with LRU eviction and TTL support

    Caches HTTP responses to reduce bandwidth usage.
    Accepts any type of response data (Response objects, dicts, etc.)
    """

    def __init__(self, max_size: int = 1000, ttl_seconds: int = 300):
        """
        Initialize response cache

        Args:
            max_size: Maximum number of cached responses
            ttl_seconds: Time-to-live for cached items in seconds (default: 5 minutes)
        """
        # Store tuples of (data, timestamp)
        self.cache: OrderedDict[str, Tuple[Any, float]] = OrderedDict()
        self.max_size = max_size
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()

    def get(self, url: str) -> Optional[Any]:
        """
        Get cached response if available and not expired (moves item to end for LRU)

        Args:
            url: Cache key (typically URL)

        Returns:
            Cached response or None if not found or expired
        """
        with self._lock:
            if url in self.cache:
                data, timestamp = self.cache[url]
                # Check if expired
                if time.time() - timestamp > self.ttl_seconds:
                    # Remove expired entry
                    del self.cache[url]
                    return None
                # Move to end to mark as recently used
                self.cache.move_to_end(url)
                return data
            return None

    def set(self, url: str, data: Any) -> None:
        """
        Cache a response with current timestamp

        Args:
            url: Cache key (typically URL)
            data: Response data to cache (Response object or any data)
        """
        current_time = time.time()
        with self._lock:
            # If key exists, update and move to end
            if url in self.cache:
                self.cache.move_to_end(url)
                self.cache[url] = (data, current_time)
                return

            # LRU eviction: remove least recently used (first item) if at capacity
            if len(self.cache) >= self.max_size:
                self.cache.popitem(last=False)
            self.cache[url] = (data, current_time)

    def has(self, url: str) -> bool:
        """
        Check if URL is cached and not expired

        Args:
            url: URL to check

        Returns:
            True if URL is cached and not expired
        """
        with self._lock:
            if url in self.cache:
                data, timestamp = self.cache[url]
                if time.time() - timestamp > self.ttl_seconds:
                    del self.cache[url]
                    return False
                return True
            return False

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

