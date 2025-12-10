"""
Unit tests for AI report enhancer module

Note: Tests that require the anthropic client are mocked at the class level.
For full integration tests with real API calls, set ANTHROPIC_API_KEY env var
and run integration tests separately.
"""

import pytest
import sys
from unittest.mock import Mock, patch, MagicMock, PropertyMock
import json

# Mock the anthropic module since it may not be installed
mock_anthropic_module = MagicMock()
sys.modules['anthropic'] = mock_anthropic_module

# Need to reload the module after setting up the mock
import importlib
from src.reporting import ai_enhancer
importlib.reload(ai_enhancer)

from src.reporting.ai_enhancer import AIReportEnhancer, AIReportError


class TestAIReportEnhancer:
    """Tests for AIReportEnhancer class"""

    def setup_method(self):
        """Reset the mock anthropic module before each test"""
        # Create a fresh mock client for each test
        fresh_mock_client = MagicMock()
        mock_anthropic_module.Anthropic.return_value = fresh_mock_client

    def test_init_without_api_key(self):
        """Test initialization without API key"""
        with patch.dict('os.environ', {}, clear=True):
            enhancer = AIReportEnhancer()
            assert enhancer.api_key is None
            assert enhancer.is_available is False

    def test_init_with_api_key_sets_key(self):
        """Test initialization with API key stores the key"""
        enhancer = AIReportEnhancer(api_key='test-key')
        assert enhancer.api_key == 'test-key'
        # Client should be created (mocked)
        assert enhancer._client is not None

    def test_init_with_env_api_key(self):
        """Test initialization with environment variable API key"""
        with patch.dict('os.environ', {'ANTHROPIC_API_KEY': 'env-key'}):
            enhancer = AIReportEnhancer()
            assert enhancer.api_key == 'env-key'

    def test_is_available_true_when_client_exists(self):
        """Test is_available returns True when client is set"""
        enhancer = AIReportEnhancer(api_key='test-key')
        assert enhancer._client is not None
        assert enhancer.is_available is True

    def test_is_available_false_without_client(self):
        """Test is_available returns False without client"""
        with patch.dict('os.environ', {}, clear=True):
            enhancer = AIReportEnhancer()
            assert enhancer.is_available is False

    def test_default_model(self):
        """Test default model is set correctly"""
        assert AIReportEnhancer.DEFAULT_MODEL == "claude-sonnet-4-20250514"

    def test_custom_model(self):
        """Test custom model can be specified"""
        enhancer = AIReportEnhancer(api_key='key', model='custom-model')
        assert enhancer.model == 'custom-model'

    def test_default_max_tokens(self):
        """Test default max tokens"""
        enhancer = AIReportEnhancer(api_key='key')
        assert enhancer.max_tokens == 4096

    def test_custom_max_tokens(self):
        """Test custom max tokens can be specified"""
        enhancer = AIReportEnhancer(api_key='key', max_tokens=8192)
        assert enhancer.max_tokens == 8192

    def test_generate_enhanced_report_unavailable(self):
        """Test generate_enhanced_report returns None when unavailable"""
        with patch.dict('os.environ', {}, clear=True):
            enhancer = AIReportEnhancer()
            result = enhancer.generate_enhanced_report({'url': 'http://test.com'})
            assert result is None

    def test_generate_enhanced_report_success(self):
        """Test successful AI report generation"""
        enhancer = AIReportEnhancer(api_key='test-key')

        # Mock the client response directly
        mock_content = Mock()
        mock_content.text = "# Generated Report\nThis is an AI-generated report."

        mock_message = Mock()
        mock_message.content = [mock_content]

        enhancer._client.messages.create.return_value = mock_message

        scan_result = {
            'url': 'http://test.com',
            'vulnerable': True,
            'confidence': 'high',
            'confidence_score': 85
        }
        result = enhancer.generate_enhanced_report(scan_result)

        assert result == "# Generated Report\nThis is an AI-generated report."
        enhancer._client.messages.create.assert_called_once()

    def test_generate_enhanced_report_handles_exception(self):
        """Test exception handling in report generation"""
        enhancer = AIReportEnhancer(api_key='test-key')
        enhancer._client.messages.create.side_effect = Exception("API Error")

        result = enhancer.generate_enhanced_report({'url': 'http://test.com'})
        assert result is None

    def test_generate_enhanced_report_empty_response(self):
        """Test handling of empty API response"""
        enhancer = AIReportEnhancer(api_key='test-key')

        mock_message = Mock()
        mock_message.content = []
        enhancer._client.messages.create.return_value = mock_message

        result = enhancer.generate_enhanced_report({'url': 'http://test.com'})
        assert result is None

    def test_generate_executive_summary_unavailable(self):
        """Test executive summary returns None when unavailable"""
        with patch.dict('os.environ', {}, clear=True):
            enhancer = AIReportEnhancer()
            result = enhancer.generate_executive_summary({'url': 'http://test.com'})
            assert result is None

    def test_generate_executive_summary_success(self):
        """Test successful executive summary generation"""
        # Create a completely fresh enhancer with its own mock
        enhancer = AIReportEnhancer(api_key='test-key')

        # Explicitly clear any previous state and set up fresh mock
        mock_content = Mock()
        mock_content.text = "Executive summary text."

        mock_message = Mock()
        mock_message.content = [mock_content]

        # Clear any existing side_effect and set return value
        enhancer._client.messages.create.side_effect = None
        enhancer._client.messages.create.return_value = mock_message

        result = enhancer.generate_executive_summary({
            'url': 'http://test.com',
            'confidence': 'high',
            'confidence_score': 90,
            'rce_confirmed': True
        })
        assert result == "Executive summary text."

    def test_generate_reproduction_steps_unavailable(self):
        """Test reproduction steps returns None when unavailable"""
        with patch.dict('os.environ', {}, clear=True):
            enhancer = AIReportEnhancer()
            result = enhancer.generate_reproduction_steps({'url': 'http://test.com'})
            assert result is None

    def test_generate_reproduction_steps_success(self):
        """Test successful reproduction steps generation"""
        enhancer = AIReportEnhancer(api_key='test-key')

        mock_content = Mock()
        mock_content.text = "Step 1: Do this\nStep 2: Do that"

        mock_message = Mock()
        mock_message.content = [mock_content]

        # Clear any existing side_effect and set return value
        enhancer._client.messages.create.side_effect = None
        enhancer._client.messages.create.return_value = mock_message

        result = enhancer.generate_reproduction_steps({
            'url': 'http://test.com',
            'endpoints': [{'url': '/rsc', 'status': 200, 'flight_protocol': True}],
            'findings': {'react_version': '19.1.0'},
            'rce_test': {}
        })
        assert "Step 1" in result

    def test_build_report_prompt_truncation(self):
        """Test prompt truncation for large scan results"""
        enhancer = AIReportEnhancer(api_key='test-key')

        # Create large scan result
        large_result = {
            'url': 'http://test.com',
            'data': 'x' * 10000
        }

        prompt = enhancer._build_report_prompt(large_result)
        # Should contain truncation indicator
        assert '(truncated)' in prompt or len(prompt) < 12000

    def test_build_executive_summary_prompt(self):
        """Test executive summary prompt construction"""
        enhancer = AIReportEnhancer(api_key='test-key')
        prompt = enhancer._build_executive_summary_prompt({
            'url': 'http://vulnerable.com',
            'confidence': 'high',
            'confidence_score': 95,
            'rce_confirmed': True
        })
        assert 'http://vulnerable.com' in prompt
        assert 'high' in prompt
        assert 'CVE-2025-55182' in prompt

    def test_build_reproduction_prompt(self):
        """Test reproduction prompt construction"""
        enhancer = AIReportEnhancer(api_key='test-key')
        prompt = enhancer._build_reproduction_prompt({
            'url': 'http://target.com',
            'endpoints': [
                {'url': '/_next/rsc', 'status': 200, 'flight_protocol': True}
            ],
            'findings': {'react_version': '19.0.0'},
            'rce_test': {'rce_confirmed': False}
        })
        assert 'http://target.com' in prompt
        assert '/_next/rsc' in prompt
        assert '19.0.0' in prompt

    def test_build_reproduction_prompt_no_endpoints(self):
        """Test reproduction prompt with no endpoints"""
        enhancer = AIReportEnhancer(api_key='test-key')
        prompt = enhancer._build_reproduction_prompt({
            'url': 'http://target.com',
            'endpoints': [],
            'findings': {},
            'rce_test': {}
        })
        assert 'http://target.com' in prompt
        assert '(none detected)' in prompt


class TestAIReportError:
    """Tests for AIReportError exception"""

    def test_exception_creation(self):
        """Test AIReportError can be raised"""
        with pytest.raises(AIReportError):
            raise AIReportError("Test error")

    def test_exception_message(self):
        """Test AIReportError message"""
        try:
            raise AIReportError("Test message")
        except AIReportError as e:
            assert str(e) == "Test message"

    def test_exception_inheritance(self):
        """Test AIReportError inherits from Exception"""
        assert issubclass(AIReportError, Exception)
