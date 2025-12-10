"""
Unit tests for ReportGenerator module
"""

import pytest
import sys
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime

# Create a mock anthropic module before importing
mock_anthropic = MagicMock()
sys.modules['anthropic'] = mock_anthropic

from src.reporting.generator import ReportGenerator


class TestReportGenerator:
    """Tests for ReportGenerator class"""

    def test_init_default(self):
        """Test default initialization"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            assert generator.use_ai is False
            assert generator.ai_enhancer is None
            assert generator.researcher == 'Security Researcher'

    def test_init_with_researcher(self):
        """Test initialization with custom researcher"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator(researcher='TestResearcher')
            assert generator.researcher == 'TestResearcher'

    def test_init_with_env_researcher(self):
        """Test researcher from environment variable"""
        with patch.dict('os.environ', {'RESEARCHER_HANDLE': 'EnvResearcher'}):
            generator = ReportGenerator()
            assert generator.researcher == 'EnvResearcher'

    def test_init_use_ai_without_key(self):
        """Test AI mode falls back when no API key"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator(use_ai=True)
            # Should fall back to static mode
            assert generator.use_ai is False

    def test_init_use_ai_with_key(self):
        """Test AI mode enabled with API key"""
        mock_client = Mock()
        mock_anthropic.Anthropic.return_value = mock_client

        generator = ReportGenerator(use_ai=True, api_key='test-key')
        assert generator.use_ai is True
        assert generator.ai_enhancer is not None

    def test_generate_report_static(self):
        """Test static report generation"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            scan_result = {
                'url': 'http://test.com',
                'timestamp': '2025-12-10T10:00:00',
                'confidence': 'high',
                'waf_protection': {},
                'findings': {},
                'endpoints': [],
                'indicators': {}
            }
            report = generator.generate_report(scan_result)

            assert '# URGENT: React2Shell' in report
            assert 'http://test.com' in report
            assert 'CVE-2025-55182' in report

    def test_generate_report_with_findings(self):
        """Test report with vulnerability findings"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            scan_result = {
                'url': 'http://vulnerable.com',
                'timestamp': '2025-12-10T10:00:00',
                'confidence': 'high',
                'waf_protection': {'protected': True, 'waf_type': 'Cloudflare'},
                'findings': {
                    'react_version': '19.1.0',
                    'react_19_detected': True,
                    'rsc_enabled': True
                },
                'endpoints': [
                    {'url': '/_next/rsc', 'status': 200, 'flight_protocol': True}
                ],
                'indicators': {'nextjs': True}
            }
            report = generator.generate_report(scan_result)

            assert '19.1.0' in report
            assert 'React 19.x detected' in report
            assert 'React Server Components enabled' in report
            assert 'Next.js framework detected' in report
            assert 'Cloudflare' in report

    def test_generate_report_with_ai_success(self):
        """Test AI-enhanced report generation"""
        mock_client = Mock()
        mock_anthropic.Anthropic.return_value = mock_client

        # Create mock enhancer
        mock_enhancer = Mock()
        mock_enhancer.is_available = True
        mock_enhancer.generate_enhanced_report.return_value = "# AI Generated Report\nTest content"

        with patch('src.reporting.generator.AIReportEnhancer', return_value=mock_enhancer):
            generator = ReportGenerator(use_ai=True, api_key='test-key')
            generator.ai_enhancer = mock_enhancer

            scan_result = {'url': 'http://test.com'}
            report = generator.generate_report(scan_result)

            assert report == "# AI Generated Report\nTest content"
            mock_enhancer.generate_enhanced_report.assert_called_once_with(scan_result)

    def test_generate_report_ai_fallback(self):
        """Test fallback to static when AI fails"""
        mock_client = Mock()
        mock_anthropic.Anthropic.return_value = mock_client

        mock_enhancer = Mock()
        mock_enhancer.is_available = True
        mock_enhancer.generate_enhanced_report.return_value = None

        with patch('src.reporting.generator.AIReportEnhancer', return_value=mock_enhancer):
            generator = ReportGenerator(use_ai=True, api_key='test-key')
            generator.ai_enhancer = mock_enhancer

            scan_result = {
                'url': 'http://test.com',
                'timestamp': '2025-12-10',
                'confidence': 'high',
                'waf_protection': {},
                'findings': {},
                'endpoints': [],
                'indicators': {}
            }
            report = generator.generate_report(scan_result)

            # Should fall back to static
            assert '# URGENT: React2Shell' in report

    def test_generate_report_force_static(self):
        """Test force_static parameter bypasses AI"""
        mock_client = Mock()
        mock_anthropic.Anthropic.return_value = mock_client

        mock_enhancer = Mock()
        mock_enhancer.is_available = True

        with patch('src.reporting.generator.AIReportEnhancer', return_value=mock_enhancer):
            generator = ReportGenerator(use_ai=True, api_key='test-key')
            generator.ai_enhancer = mock_enhancer

            scan_result = {
                'url': 'http://test.com',
                'timestamp': '2025-12-10',
                'confidence': 'high',
                'waf_protection': {},
                'findings': {},
                'endpoints': [],
                'indicators': {}
            }
            report = generator.generate_report(scan_result, force_static=True)

            # AI should not be called
            mock_enhancer.generate_enhanced_report.assert_not_called()
            assert '# URGENT: React2Shell' in report

    def test_generate_summary_basic(self):
        """Test basic summary generation"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            results = [
                {'url': 'http://test1.com', 'vulnerable': True, 'confidence': 'high'},
                {'url': 'http://test2.com', 'vulnerable': True, 'confidence': 'medium'},
                {'url': 'http://test3.com', 'vulnerable': False}
            ]
            summary = generator.generate_summary(results)

            assert '# React2Shell Scan Summary' in summary
            assert 'Total Targets**: 3' in summary
            assert 'Vulnerable Targets**: 2' in summary
            assert 'http://test1.com' in summary

    def test_generate_summary_with_scores(self):
        """Test summary with confidence scores"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            results = [
                {
                    'url': 'http://vuln.com',
                    'vulnerable': True,
                    'confidence': 'high',
                    'confidence_score': 95,
                    'waf_protection': {'protected': True, 'waf_type': 'AWS WAF'}
                }
            ]
            summary = generator.generate_summary(results)

            assert 'Score: 95/100' in summary
            assert 'WAF: AWS WAF' in summary

    def test_generate_summary_rce_confirmed(self):
        """Test summary with RCE confirmed targets"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            results = [
                {
                    'url': 'http://critical.com',
                    'vulnerable': True,
                    'confidence': 'critical',
                    'rce_confirmed': True
                }
            ]
            summary = generator.generate_summary(results)

            assert 'RCE Confirmed**: 1' in summary

    def test_generate_report_includes_poc(self):
        """Test report includes proof of concept section"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            scan_result = {
                'url': 'http://test.com',
                'timestamp': '2025-12-10',
                'confidence': 'high',
                'waf_protection': {},
                'findings': {},
                'endpoints': [],
                'indicators': {}
            }
            report = generator.generate_report(scan_result)

            assert '## Proof of Concept' in report
            assert 'curl' in report

    def test_generate_report_includes_remediation(self):
        """Test report includes remediation section"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            scan_result = {
                'url': 'http://test.com',
                'timestamp': '2025-12-10',
                'confidence': 'high',
                'waf_protection': {},
                'findings': {},
                'endpoints': [],
                'indicators': {}
            }
            report = generator.generate_report(scan_result)

            assert '## Remediation' in report
            assert 'npm install react@latest' in report

    def test_generate_report_includes_references(self):
        """Test report includes references section"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            scan_result = {
                'url': 'http://test.com',
                'timestamp': '2025-12-10',
                'confidence': 'high',
                'waf_protection': {},
                'findings': {},
                'endpoints': [],
                'indicators': {}
            }
            report = generator.generate_report(scan_result)

            assert '## References' in report
            assert 'react.dev/security' in report

    def test_generate_report_endpoint_display(self):
        """Test endpoints are displayed correctly in report"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            scan_result = {
                'url': 'http://test.com',
                'timestamp': '2025-12-10',
                'confidence': 'high',
                'waf_protection': {},
                'findings': {},
                'endpoints': [
                    {'url': '/_next/rsc', 'status': 200, 'flight_protocol': True},
                    {'url': '/api/action', 'status': 200, 'flight_protocol': False},
                ],
                'indicators': {}
            }
            report = generator.generate_report(scan_result)

            assert '/_next/rsc' in report
            assert 'Flight Protocol' in report
            assert 'RSC Endpoints Found (2)' in report

    def test_generate_report_limits_endpoints(self):
        """Test report limits displayed endpoints"""
        with patch.dict('os.environ', {}, clear=True):
            generator = ReportGenerator()
            # Create 10 endpoints
            endpoints = [{'url': f'/endpoint{i}', 'status': 200, 'flight_protocol': False}
                         for i in range(10)]

            scan_result = {
                'url': 'http://test.com',
                'timestamp': '2025-12-10',
                'confidence': 'high',
                'waf_protection': {},
                'findings': {},
                'endpoints': endpoints,
                'indicators': {}
            }
            report = generator.generate_report(scan_result)

            # Should show only first 5
            assert '/endpoint0' in report
            assert '/endpoint4' in report
            assert '/endpoint5' not in report
