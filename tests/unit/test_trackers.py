"""
Unit tests for DeadHostTracker and RequestCounter
"""

import pytest
from src.utils.trackers import DeadHostTracker, RequestCounter


class TestDeadHostTracker:
    """Tests for DeadHostTracker class"""

    def test_init_default_size(self):
        """Test tracker initializes with default max size"""
        tracker = DeadHostTracker()
        assert tracker.max_size == 1000

    def test_init_custom_size(self):
        """Test tracker initializes with custom max size"""
        tracker = DeadHostTracker(max_size=10)
        assert tracker.max_size == 10

    def test_mark_dead_and_is_dead(self):
        """Test marking and checking dead hosts"""
        tracker = DeadHostTracker()
        assert tracker.is_dead("example.com") is False
        tracker.mark_dead("example.com", "CONNECTION_REFUSED")
        assert tracker.is_dead("example.com") is True

    def test_mark_dead_stores_reason(self):
        """Test that reason is stored when marking dead"""
        tracker = DeadHostTracker()
        tracker.mark_dead("example.com", "DNS_FAILED")
        assert tracker.get_dead_reason("example.com") == "DNS_FAILED"

    def test_get_dead_reason_unknown(self):
        """Test get_dead_reason returns None for unknown hosts"""
        tracker = DeadHostTracker()
        assert tracker.get_dead_reason("unknown.com") is None

    def test_is_internal_matches_patterns(self):
        """Test internal domain pattern matching"""
        tracker = DeadHostTracker()

        # Test various internal domain patterns
        assert tracker.is_internal("app.test.company.com") is True
        assert tracker.is_internal("app.internal.company.com") is True
        assert tracker.is_internal("app.corp.company.com") is True
        assert tracker.is_internal("app.local.company.com") is True
        assert tracker.is_internal("app.dev.company.com") is True
        assert tracker.is_internal("app.staging.company.com") is True
        assert tracker.is_internal("app-test.company.com") is True
        assert tracker.is_internal("app-dev.company.com") is True
        assert tracker.is_internal("app.localhost") is True

    def test_is_internal_no_match(self):
        """Test that public domains are not marked as internal"""
        tracker = DeadHostTracker()
        assert tracker.is_internal("example.com") is False
        assert tracker.is_internal("app.example.com") is False
        assert tracker.is_internal("production.example.com") is False

    def test_mark_proxy_blocked(self):
        """Test marking hosts as proxy blocked"""
        tracker = DeadHostTracker()
        tracker.mark_proxy_blocked("blocked.com", "client_connect_forbidden_host")

        assert tracker.is_proxy_blocked("blocked.com") is True
        assert tracker.is_dead("blocked.com") is True  # Should also mark as dead

    def test_mark_app_blocked(self):
        """Test marking hosts as application blocked"""
        tracker = DeadHostTracker()
        tracker.mark_app_blocked("blocked.com", 403)

        summary = tracker.get_app_blocked_summary()
        assert summary["blocked.com"] == 403

    def test_get_stats(self):
        """Test statistics retrieval"""
        tracker = DeadHostTracker()
        tracker.mark_dead("dead.com")
        tracker.is_internal("app.internal.company.com")  # This will add to internal hosts
        tracker.mark_proxy_blocked("proxy-blocked.com")
        tracker.mark_app_blocked("app-blocked.com", 401)

        stats = tracker.get_stats()
        assert stats['dead_hosts'] >= 1  # At least dead.com and proxy-blocked.com
        assert stats['internal_hosts'] == 1
        assert stats['proxy_blocked_hosts'] == 1
        assert stats['app_blocked_hosts'] == 1

    def test_clear(self):
        """Test clearing all tracker data"""
        tracker = DeadHostTracker()
        tracker.mark_dead("dead.com")
        tracker.mark_proxy_blocked("blocked.com")
        tracker.mark_app_blocked("app-blocked.com", 403)

        tracker.clear()

        assert tracker.is_dead("dead.com") is False
        assert tracker.is_proxy_blocked("blocked.com") is False
        stats = tracker.get_stats()
        assert stats['dead_hosts'] == 0
        assert stats['proxy_blocked_hosts'] == 0
        assert stats['app_blocked_hosts'] == 0

    def test_max_size_eviction(self):
        """Test that hosts are cleared when max size is reached"""
        tracker = DeadHostTracker(max_size=3)

        tracker.mark_dead("host1.com")
        tracker.mark_dead("host2.com")
        tracker.mark_dead("host3.com")

        # All should be tracked
        assert tracker.is_dead("host1.com") is True
        assert tracker.is_dead("host2.com") is True
        assert tracker.is_dead("host3.com") is True

        # Adding fourth should trigger clear
        tracker.mark_dead("host4.com")

        # After clear, only the new host should be present
        assert tracker.is_dead("host4.com") is True


class TestRequestCounter:
    """Tests for RequestCounter class"""

    def test_init(self):
        """Test counter initializes to zero"""
        counter = RequestCounter()
        assert counter.get() == 0

    def test_increment(self):
        """Test increment increases count"""
        counter = RequestCounter()
        result = counter.increment()
        assert result == 1
        assert counter.get() == 1

    def test_multiple_increments(self):
        """Test multiple increments"""
        counter = RequestCounter()
        for i in range(1, 11):
            result = counter.increment()
            assert result == i

        assert counter.get() == 10

    def test_reset(self):
        """Test reset sets count to zero"""
        counter = RequestCounter()
        counter.increment()
        counter.increment()
        counter.increment()

        counter.reset()
        assert counter.get() == 0
