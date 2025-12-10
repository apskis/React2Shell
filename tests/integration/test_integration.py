#!/usr/bin/env python3
"""
Integration tests for React2Shell modular refactoring
Tests that all modules work together correctly
"""

import sys
import os

# Add project root to path
project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, project_root)

def test_imports():
    """Test that all modules can be imported"""
    print("[TEST] Testing module imports...")
    
    try:
        # Test utilities
        from src.utils.logger import LogWriter
        from src.utils.validators import mask_credentials, mask_api_key
        from src.utils.network import get_public_ip, get_local_ip
        from src.utils.cache import ResponseCache
        from src.utils.trackers import DeadHostTracker
        print("  [OK] Utilities imported successfully")
    except Exception as e:
        print(f"  [FAIL] Utilities import failed: {e}")
        return False
    
    try:
        # Test scanner modules
        from src.scanner.constants import (
            FLIGHT_PROTOCOL_PATTERNS,
            RSC_ENDPOINTS,
            VULNERABLE_REACT_VERSIONS
        )
        from src.scanner.proxy_manager import ProxyManager
        from src.scanner.payloads import PayloadTester
        from src.scanner.os_fingerprint import OSFingerprinter
        from src.scanner.waf_detector import WAFDetector
        from src.scanner.client import HTTPClient
        from src.scanner.detector import VulnerabilityDetector
        from src.scanner.auth_bypass import generate_auth_bypass_attempts
        from src.scanner.scanner import ReactScanner
        print("  [OK] Scanner modules imported successfully")
    except Exception as e:
        print(f"  [FAIL] Scanner modules import failed: {e}")
        return False
    
    try:
        # Test CVE modules
        from src.cve.database import KNOWN_CVES, FINDING_TO_INDICATOR
        from src.cve.nvd_client import NVDClient
        from src.cve.correlator import CVECorrelator
        print("  [OK] CVE modules imported successfully")
    except Exception as e:
        print(f"  [FAIL] CVE modules import failed: {e}")
        return False
    
    try:
        # Test reporting modules
        from src.reporting.generator import ReportGenerator
        from src.reporting.analyzer import ResultAnalyzer
        print("  [OK] Reporting modules imported successfully")
    except Exception as e:
        print(f"  [FAIL] Reporting modules import failed: {e}")
        return False
    
    return True

def test_initialization():
    """Test that classes can be initialized"""
    print("\n[TEST] Testing class initialization...")
    
    try:
        from src.utils.cache import ResponseCache
        from src.utils.trackers import DeadHostTracker
        from src.scanner.waf_detector import WAFDetector
        from src.scanner.detector import VulnerabilityDetector
        from src.reporting.generator import ReportGenerator
        from src.reporting.analyzer import ResultAnalyzer
        
        cache = ResponseCache()
        tracker = DeadHostTracker()
        waf_detector = WAFDetector()
        generator = ReportGenerator()
        analyzer = ResultAnalyzer()
        
        print("  [OK] Core classes initialized successfully")
        return True
    except Exception as e:
        print(f"  [FAIL] Class initialization failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_scanner_initialization():
    """Test ReactScanner initialization"""
    print("\n[TEST] Testing ReactScanner initialization...")
    
    try:
        from src.scanner import ReactScanner
        
        scanner = ReactScanner(
            timeout=10,
            threads=2,
            verbose=False,
            safe_mode=True  # Use safe mode for testing
        )
        
        print("  [OK] ReactScanner initialized successfully")
        print(f"  [OK] Scanner has {scanner.threads} threads")
        print(f"  [OK] Safe mode: {scanner.safe_mode}")
        return True
    except Exception as e:
        print(f"  [FAIL] ReactScanner initialization failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_cve_correlator():
    """Test CVE correlator functionality"""
    print("\n[TEST] Testing CVE correlator...")
    
    try:
        from src.cve import CVECorrelator
        from tests.fixtures.mock_data import MOCK_SCAN_RESULT
        
        correlator = CVECorrelator()
        cves = correlator.correlate_findings(MOCK_SCAN_RESULT)
        print(f"  [OK] CVE correlation found {len(cves)} CVEs")
        
        if cves:
            print(f"  [OK] Top CVE: {cves[0]['id']} ({cves[0]['severity']})")
        
        return True
    except Exception as e:
        print(f"  [FAIL] CVE correlator test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_report_generation():
    """Test report generation"""
    print("\n[TEST] Testing report generation...")
    
    try:
        from src.reporting import ReportGenerator
        from tests.fixtures.mock_data import MOCK_REPORT_DATA
        
        generator = ReportGenerator()
        report = generator.generate_report(MOCK_REPORT_DATA)
        
        if report and len(report) > 100:
            print(f"  [OK] Report generated successfully ({len(report)} characters)")
            print(f"  [OK] Report contains URL: {'example.com' in report}")
            return True
        else:
            print("  [FAIL] Report too short or empty")
            return False
    except Exception as e:
        print(f"  [FAIL] Report generation test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_result_analysis():
    """Test result analysis"""
    print("\n[TEST] Testing result analysis...")
    
    try:
        from src.reporting import ResultAnalyzer
        from tests.fixtures.mock_data import MOCK_RESULTS
        
        analyzer = ResultAnalyzer()
        analysis = analyzer.analyze(MOCK_RESULTS)
        
        print(f"  [OK] Analysis completed")
        print(f"  [OK] Total targets: {analysis['total_targets']}")
        print(f"  [OK] Vulnerable: {analysis['vulnerable_count']}")
        print(f"  [OK] WAF protected: {analysis['waf_protected']}")
        
        # Test filtering
        vulnerable = analyzer.filter_vulnerable(MOCK_RESULTS)
        print(f"  [OK] Filtered {len(vulnerable)} vulnerable results")
        
        return True
    except Exception as e:
        print(f"  [FAIL] Result analysis test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    """Run all integration tests"""
    print("=" * 60)
    print("React2Shell Integration Tests")
    print("=" * 60)
    print()
    
    tests = [
        ("Module Imports", test_imports),
        ("Class Initialization", test_initialization),
        ("Scanner Initialization", test_scanner_initialization),
        ("CVE Correlator", test_cve_correlator),
        ("Report Generation", test_report_generation),
        ("Result Analysis", test_result_analysis),
    ]
    
    results = []
    for name, test_func in tests:
        try:
            result = test_func()
            results.append((name, result))
        except Exception as e:
            print(f"  ✗ {name} crashed: {e}")
            results.append((name, False))
    
    print("\n" + "=" * 60)
    print("Test Results Summary")
    print("=" * 60)
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for name, result in results:
        status = "[PASS]" if result else "[FAIL]"
        print(f"{status}: {name}")
    
    print(f"\nTotal: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n[SUCCESS] All integration tests passed!")
        return 0
    else:
        print(f"\n[WARNING] {total - passed} test(s) failed")
        return 1

if __name__ == '__main__':
    sys.exit(main())

