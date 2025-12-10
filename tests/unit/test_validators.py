"""
Unit tests for validators module
"""

import pytest
from src.utils.validators import validate_url, validate_proxy_url, mask_credentials, mask_api_key


class TestValidateUrl:
    """Tests for validate_url function"""

    def test_valid_http_url(self):
        """Test valid HTTP URL"""
        assert validate_url("http://example.com") is True

    def test_valid_https_url(self):
        """Test valid HTTPS URL"""
        assert validate_url("https://example.com") is True

    def test_valid_url_with_path(self):
        """Test valid URL with path"""
        assert validate_url("https://example.com/path/to/resource") is True

    def test_valid_url_with_port(self):
        """Test valid URL with port"""
        assert validate_url("https://example.com:8080") is True

    def test_valid_url_with_query(self):
        """Test valid URL with query string"""
        assert validate_url("https://example.com?param=value") is True

    def test_invalid_url_no_scheme(self):
        """Test URL without scheme is invalid"""
        assert validate_url("example.com") is False

    def test_invalid_url_no_netloc(self):
        """Test URL without netloc is invalid"""
        assert validate_url("http://") is False

    def test_invalid_url_empty(self):
        """Test empty string is invalid"""
        assert validate_url("") is False

    def test_invalid_url_just_scheme(self):
        """Test just scheme is invalid"""
        assert validate_url("https://") is False


class TestValidateProxyUrl:
    """Tests for validate_proxy_url function"""

    def test_valid_http_proxy(self):
        """Test valid HTTP proxy URL"""
        assert validate_proxy_url("http://proxy.example.com:8080") is True

    def test_valid_https_proxy(self):
        """Test valid HTTPS proxy URL"""
        assert validate_proxy_url("https://proxy.example.com:8080") is True

    def test_valid_socks4_proxy(self):
        """Test valid SOCKS4 proxy URL"""
        assert validate_proxy_url("socks4://proxy.example.com:1080") is True

    def test_valid_socks5_proxy(self):
        """Test valid SOCKS5 proxy URL"""
        assert validate_proxy_url("socks5://proxy.example.com:1080") is True

    def test_valid_proxy_with_auth(self):
        """Test valid proxy URL with authentication"""
        assert validate_proxy_url("http://user:pass@proxy.example.com:8080") is True

    def test_invalid_proxy_ftp_scheme(self):
        """Test FTP scheme is invalid for proxy"""
        assert validate_proxy_url("ftp://proxy.example.com") is False

    def test_invalid_proxy_no_scheme(self):
        """Test proxy without scheme is invalid"""
        assert validate_proxy_url("proxy.example.com:8080") is False


class TestMaskCredentials:
    """Tests for mask_credentials function"""

    def test_mask_http_credentials(self):
        """Test masking HTTP credentials"""
        url = "http://username:password@proxy.example.com:8080"
        masked = mask_credentials(url)
        assert masked == "http://****:****@proxy.example.com:8080"

    def test_mask_https_credentials(self):
        """Test masking HTTPS credentials"""
        url = "https://admin:secretpass@api.example.com"
        masked = mask_credentials(url)
        assert masked == "https://****:****@api.example.com"

    def test_no_credentials_unchanged(self):
        """Test URL without credentials is unchanged"""
        url = "https://example.com/path"
        masked = mask_credentials(url)
        assert masked == url

    def test_mask_complex_credentials(self):
        """Test masking complex credentials with special characters"""
        url = "http://user@name:p@ss:word@proxy.com:8080"
        masked = mask_credentials(url)
        # Should mask the first user:pass pattern found
        assert "****:****@" in masked


class TestMaskApiKey:
    """Tests for mask_api_key function"""

    def test_mask_long_api_key(self):
        """Test masking long API key shows first 4 and last 4"""
        api_key = "abcd1234567890wxyz"
        masked = mask_api_key(api_key)
        assert masked == "abcd****wxyz"

    def test_mask_short_api_key(self):
        """Test masking short API key returns all stars"""
        api_key = "short"
        masked = mask_api_key(api_key)
        assert masked == "****"

    def test_mask_exactly_8_chars(self):
        """Test masking exactly 8 character API key"""
        api_key = "12345678"
        masked = mask_api_key(api_key)
        assert masked == "****"

    def test_mask_9_chars(self):
        """Test masking 9 character API key"""
        api_key = "123456789"
        masked = mask_api_key(api_key)
        assert masked == "1234****6789"

    def test_mask_none_api_key(self):
        """Test masking None API key"""
        masked = mask_api_key(None)
        assert masked == "not set"

    def test_mask_empty_api_key(self):
        """Test masking empty API key"""
        masked = mask_api_key("")
        assert masked == "not set"
