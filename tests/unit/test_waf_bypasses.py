"""
Unit tests for WAF bypass generator module
"""

import pytest
from src.scanner.waf_bypasses import WAFBypassGenerator, get_waf_bypasses


class TestWAFBypassGenerator:
    """Tests for WAFBypassGenerator class"""

    def setup_method(self):
        """Set up test fixtures"""
        self.generator = WAFBypassGenerator()
        self.sample_payload = {
            'headers': {
                'Content-Type': 'multipart/form-data; boundary=----test',
                'Next-Action': 'x',
                'Accept': '*/*'
            },
            'body': 'test=value&cmd=echo $((41*271))',
            'boundary': '----test'
        }

    def test_init(self):
        """Test generator initialization"""
        gen = WAFBypassGenerator()
        assert gen._bypass_attempts == 0
        assert gen._successful_bypasses == {}

    def test_get_bypasses_for_cloudflare(self):
        """Test Cloudflare-specific bypasses"""
        bypasses = self.generator.get_bypasses_for_waf('Cloudflare', self.sample_payload)
        assert len(bypasses) > 0

        # Check for Cloudflare-specific techniques
        technique_names = [name for name, _ in bypasses]
        assert any('cloudflare' in name for name in technique_names)

        # Verify bypass structure
        for name, payload in bypasses:
            assert 'headers' in payload
            assert 'body' in payload

    def test_get_bypasses_for_aws_waf(self):
        """Test AWS WAF-specific bypasses"""
        bypasses = self.generator.get_bypasses_for_waf('AWS WAF', self.sample_payload)
        assert len(bypasses) > 0

        technique_names = [name for name, _ in bypasses]
        assert any('aws' in name for name in technique_names)

    def test_get_bypasses_for_akamai(self):
        """Test Akamai-specific bypasses"""
        bypasses = self.generator.get_bypasses_for_waf('Akamai', self.sample_payload)
        assert len(bypasses) > 0

        technique_names = [name for name, _ in bypasses]
        assert any('akamai' in name for name in technique_names)

    def test_get_bypasses_for_imperva(self):
        """Test Imperva-specific bypasses"""
        bypasses = self.generator.get_bypasses_for_waf('Imperva', self.sample_payload)
        assert len(bypasses) > 0

        technique_names = [name for name, _ in bypasses]
        assert any('imperva' in name for name in technique_names)

    def test_get_bypasses_for_modsecurity(self):
        """Test ModSecurity-specific bypasses"""
        bypasses = self.generator.get_bypasses_for_waf('ModSecurity', self.sample_payload)
        assert len(bypasses) > 0

        technique_names = [name for name, _ in bypasses]
        assert any('modsec' in name for name in technique_names)

    def test_get_bypasses_for_f5(self):
        """Test F5 BIG-IP-specific bypasses"""
        bypasses = self.generator.get_bypasses_for_waf('F5 BIG-IP', self.sample_payload)
        assert len(bypasses) > 0

        technique_names = [name for name, _ in bypasses]
        assert any('f5' in name for name in technique_names)

    def test_get_bypasses_for_fortiweb(self):
        """Test FortiWeb-specific bypasses"""
        bypasses = self.generator.get_bypasses_for_waf('FortiWeb', self.sample_payload)
        assert len(bypasses) > 0

        technique_names = [name for name, _ in bypasses]
        assert any('fortiweb' in name for name in technique_names)

    def test_get_bypasses_for_unknown_waf(self):
        """Test bypasses for unknown WAF type"""
        bypasses = self.generator.get_bypasses_for_waf('Unknown WAF', self.sample_payload)
        # Should still return generic bypasses
        assert len(bypasses) > 0

        technique_names = [name for name, _ in bypasses]
        assert any('generic' in name for name in technique_names)

    def test_get_bypasses_for_none_waf(self):
        """Test bypasses when WAF type is None"""
        bypasses = self.generator.get_bypasses_for_waf(None, self.sample_payload)
        # Should return generic bypasses only
        assert len(bypasses) > 0

    def test_generic_bypasses_always_included(self):
        """Test that generic bypasses are always included"""
        for waf_type in ['Cloudflare', 'AWS WAF', 'Unknown']:
            bypasses = self.generator.get_bypasses_for_waf(waf_type, self.sample_payload)
            technique_names = [name for name, _ in bypasses]
            assert any('generic' in name for name in technique_names)

    def test_bypass_payload_structure(self):
        """Test that bypass payloads have correct structure"""
        bypasses = self.generator.get_bypasses_for_waf('Cloudflare', self.sample_payload)

        for name, payload in bypasses:
            assert isinstance(name, str)
            assert isinstance(payload, dict)
            assert 'headers' in payload
            assert 'body' in payload
            assert isinstance(payload['headers'], dict)
            assert isinstance(payload['body'], str)

    def test_cloudflare_trusted_proxy_headers(self):
        """Test Cloudflare bypass adds trusted proxy headers"""
        bypasses = self.generator.get_bypasses_for_waf('Cloudflare', self.sample_payload)

        # Find the trusted proxy bypass
        trusted_proxy_bypass = None
        for name, payload in bypasses:
            if 'trusted_proxy' in name:
                trusted_proxy_bypass = payload
                break

        assert trusted_proxy_bypass is not None
        assert 'X-Forwarded-For' in trusted_proxy_bypass['headers']
        assert 'X-Real-IP' in trusted_proxy_bypass['headers']

    def test_akamai_browser_spoof_headers(self):
        """Test Akamai bypass adds browser-like headers"""
        bypasses = self.generator.get_bypasses_for_waf('Akamai', self.sample_payload)

        # Find the browser spoof bypass
        browser_spoof = None
        for name, payload in bypasses:
            if 'browser_spoof' in name:
                browser_spoof = payload
                break

        assert browser_spoof is not None
        assert 'User-Agent' in browser_spoof['headers']
        assert 'Mozilla' in browser_spoof['headers']['User-Agent']

    def test_modsecurity_comment_bypass(self):
        """Test ModSecurity bypass replaces spaces with comments"""
        bypasses = self.generator.get_bypasses_for_waf('ModSecurity', self.sample_payload)

        # Find the comment space bypass
        comment_bypass = None
        for name, payload in bypasses:
            if 'comment_space' in name:
                comment_bypass = payload
                break

        assert comment_bypass is not None
        # Original has spaces, bypass should have comments
        if ' ' in self.sample_payload['body']:
            assert '/**/' in comment_bypass['body']

    def test_record_success(self):
        """Test recording successful bypass"""
        self.generator.record_success('Cloudflare', 'cloudflare_unicode')
        stats = self.generator.get_stats()
        assert 'Cloudflare' in stats['successful_bypasses']
        assert stats['successful_bypasses']['Cloudflare'] == 'cloudflare_unicode'

    def test_get_stats(self):
        """Test getting statistics"""
        stats = self.generator.get_stats()
        assert 'bypass_attempts' in stats
        assert 'successful_bypasses' in stats
        assert isinstance(stats['successful_bypasses'], dict)


class TestEncodingMethods:
    """Tests for encoding helper methods"""

    def setup_method(self):
        """Set up test fixtures"""
        self.generator = WAFBypassGenerator()
        self.sample_payload = {
            'headers': {'Content-Type': 'text/plain'},
            'body': "test=value'<>",
            'boundary': None
        }

    def test_unicode_encoding(self):
        """Test Unicode encoding bypass"""
        result = self.generator._apply_unicode_encoding(self.sample_payload)
        # Should contain Unicode escape sequences
        assert '%u' in result['body'] or result['body'] != self.sample_payload['body']

    def test_double_url_encoding(self):
        """Test double URL encoding bypass"""
        result = self.generator._apply_double_url_encoding(self.sample_payload)
        # Double-encoded = should be %253d
        assert '%25' in result['body'] or result['body'] != self.sample_payload['body']

    def test_mixed_encoding(self):
        """Test mixed encoding bypass"""
        result = self.generator._apply_mixed_encoding(self.sample_payload)
        # Should contain hex escapes or HTML entities
        assert ('\\x' in result['body'] or '&lt;' in result['body'] or
                result['body'] != self.sample_payload['body'])

    def test_case_randomization(self):
        """Test case randomization"""
        # Run multiple times since it's random
        original = self.sample_payload['body']
        different_count = 0

        for _ in range(10):
            result = self.generator._apply_case_randomization(self.sample_payload)
            if result['body'] != original:
                different_count += 1

        # Should be different at least some of the time
        assert different_count > 0 or not any(c.isalpha() for c in original)

    def test_copy_payload(self):
        """Test payload copying doesn't modify original"""
        original_headers = self.sample_payload['headers'].copy()
        original_body = self.sample_payload['body']

        copy = self.generator._copy_payload(self.sample_payload)
        copy['headers']['New-Header'] = 'test'
        copy['body'] = 'modified'

        # Original should be unchanged
        assert self.sample_payload['headers'] == original_headers
        assert self.sample_payload['body'] == original_body


class TestConvenienceFunction:
    """Tests for get_waf_bypasses convenience function"""

    def test_get_waf_bypasses(self):
        """Test convenience function"""
        payload = {
            'headers': {'Content-Type': 'text/plain'},
            'body': 'test',
            'boundary': None
        }

        bypasses = get_waf_bypasses('Cloudflare', payload)
        assert len(bypasses) > 0
        assert all(isinstance(item, tuple) for item in bypasses)


class TestAllWAFTypes:
    """Test all supported WAF types return bypasses"""

    @pytest.fixture
    def generator(self):
        return WAFBypassGenerator()

    @pytest.fixture
    def sample_payload(self):
        return {
            'headers': {'Content-Type': 'text/plain'},
            'body': 'test=value',
            'boundary': None
        }

    @pytest.mark.parametrize("waf_type", [
        'Cloudflare',
        'AWS WAF',
        'Akamai',
        'Imperva',
        'Incapsula',  # Should match Imperva
        'ModSecurity',
        'F5 BIG-IP',
        'BIG-IP',  # Should match F5
        'FortiWeb',
        'Fortinet',  # Should match FortiWeb
        'Barracuda',
        'Sucuri',
        'Google Cloud Armor',
        'Fastly',
        'Citrix NetScaler',
        'NetScaler',  # Should match Citrix
    ])
    def test_waf_type_returns_bypasses(self, generator, sample_payload, waf_type):
        """Test each WAF type returns at least some bypasses"""
        bypasses = generator.get_bypasses_for_waf(waf_type, sample_payload)
        assert len(bypasses) > 0, f"No bypasses returned for {waf_type}"
