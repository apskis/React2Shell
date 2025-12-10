"""
Unit tests for ResponseCache
"""

import pytest
from src.utils.cache import ResponseCache


class TestResponseCache:
    """Tests for ResponseCache class"""

    def test_init_default_size(self):
        """Test cache initializes with default max size"""
        cache = ResponseCache()
        assert cache.max_size == 1000

    def test_init_custom_size(self):
        """Test cache initializes with custom max size"""
        cache = ResponseCache(max_size=10)
        assert cache.max_size == 10

    def test_set_and_get(self):
        """Test basic set and get operations"""
        cache = ResponseCache()
        cache.set("http://example.com", {"data": "test"})
        result = cache.get("http://example.com")
        assert result == {"data": "test"}

    def test_get_nonexistent(self):
        """Test get returns None for nonexistent key"""
        cache = ResponseCache()
        result = cache.get("http://nonexistent.com")
        assert result is None

    def test_has_existing(self):
        """Test has returns True for existing key"""
        cache = ResponseCache()
        cache.set("http://example.com", {"data": "test"})
        assert cache.has("http://example.com") is True

    def test_has_nonexistent(self):
        """Test has returns False for nonexistent key"""
        cache = ResponseCache()
        assert cache.has("http://nonexistent.com") is False

    def test_clear(self):
        """Test clear removes all entries"""
        cache = ResponseCache()
        cache.set("http://example.com", {"data": "test"})
        cache.set("http://example2.com", {"data": "test2"})
        cache.clear()
        assert cache.get("http://example.com") is None
        assert cache.get("http://example2.com") is None
        assert cache.size() == 0

    def test_size(self):
        """Test size returns correct count"""
        cache = ResponseCache()
        assert cache.size() == 0
        cache.set("http://example.com", {"data": "test"})
        assert cache.size() == 1
        cache.set("http://example2.com", {"data": "test2"})
        assert cache.size() == 2

    def test_lru_eviction(self):
        """Test LRU eviction when cache is full"""
        cache = ResponseCache(max_size=3)
        cache.set("http://first.com", {"data": "1"})
        cache.set("http://second.com", {"data": "2"})
        cache.set("http://third.com", {"data": "3"})

        # Cache is full, add fourth item
        cache.set("http://fourth.com", {"data": "4"})

        # First item (least recently used) should be evicted
        assert cache.get("http://first.com") is None
        assert cache.get("http://second.com") is not None
        assert cache.get("http://third.com") is not None
        assert cache.get("http://fourth.com") is not None

    def test_lru_access_updates_order(self):
        """Test that accessing an item moves it to most recently used"""
        cache = ResponseCache(max_size=3)
        cache.set("http://first.com", {"data": "1"})
        cache.set("http://second.com", {"data": "2"})
        cache.set("http://third.com", {"data": "3"})

        # Access first item to make it most recently used
        cache.get("http://first.com")

        # Add fourth item - second should be evicted (now least recently used)
        cache.set("http://fourth.com", {"data": "4"})

        assert cache.get("http://first.com") is not None  # Was accessed, should remain
        assert cache.get("http://second.com") is None     # Should be evicted
        assert cache.get("http://third.com") is not None
        assert cache.get("http://fourth.com") is not None

    def test_update_existing_key(self):
        """Test updating an existing key"""
        cache = ResponseCache()
        cache.set("http://example.com", {"data": "old"})
        cache.set("http://example.com", {"data": "new"})
        result = cache.get("http://example.com")
        assert result == {"data": "new"}
        assert cache.size() == 1

    def test_stores_any_type(self):
        """Test cache can store any type of value"""
        cache = ResponseCache()

        # Store dict
        cache.set("dict", {"key": "value"})
        assert cache.get("dict") == {"key": "value"}

        # Store string
        cache.set("string", "test")
        assert cache.get("string") == "test"

        # Store list
        cache.set("list", [1, 2, 3])
        assert cache.get("list") == [1, 2, 3]

        # Store None
        cache.set("none", None)
        assert cache.get("none") is None
        assert cache.has("none") is True
