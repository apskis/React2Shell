#!/usr/bin/env python3
"""
React2Shell Scanner CLI Entry Point
Refactored modular version
"""

import os
import sys
import re
import argparse
import tempfile
import json
from datetime import datetime

# Add parent directory to path for imports
parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from urllib.parse import urlparse

from src.scanner import ReactScanner, ProxyManager, CustomRulesLoader, create_example_rules_file
from src.scanner.ai_advisor import AIAdvisor, ScanMode
from src.utils.network import get_public_ip, get_local_ip
from src.utils.validators import mask_credentials, mask_api_key
from src.utils.logger import LogWriter
from src.utils.notifications import Notifier
from src.utils.state_manager import ScanStateManager, find_resumable_state, load_state_info
from src.cve.correlator import CVECorrelator
from src.reporting.ai_enhancer import AIReportEnhancer


VERSION = "v2.34.0"


def query_nvd_for_technologies(correlator: CVECorrelator, stats: dict, verbose: bool = False) -> dict:
    """
    Query NVD for CVEs related to detected technologies.

    Args:
        correlator: CVECorrelator instance
        stats: Scanner stats dictionary
        verbose: Enable verbose output

    Returns:
        Dictionary with CVE results for each technology type
    """
    nvd_results = {
        'os_cves': [],
        'react_cves': [],
        'framework_cves': [],
        'total_queries': 0
    }

    # Query for OS versions
    os_versions = stats.get('os_versions', {})
    for os_version, count in os_versions.items():
        if verbose:
            print(f"[NVD] Querying for: {os_version}")

        # Determine OS type from version string
        os_type = 'linux'
        if 'Windows' in os_version:
            os_type = 'windows'

        os_info = {'version': os_version}
        cves = correlator.query_nvd_for_os(os_type, os_info)
        nvd_results['total_queries'] += 1

        if cves:
            nvd_results['os_cves'].extend([{
                'technology': os_version,
                'count': count,
                'cves': cves[:5]  # Limit to top 5 per technology
            }])

    # Query for React versions
    react_versions = stats.get('react_versions', {})
    for version_str, count in react_versions.items():
        # Extract version number
        ver_match = re.search(r'(\d+\.\d+\.\d+)', version_str)
        if ver_match:
            version = ver_match.group(1)
            if verbose:
                print(f"[NVD] Querying for: React {version}")

            # Create mock scan result for enrich_with_nvd
            mock_result = {'findings': {'react_version': version}}
            cves = correlator.enrich_with_nvd(mock_result)
            nvd_results['total_queries'] += 1

            if cves:
                nvd_results['react_cves'].extend([{
                    'technology': f'React {version}',
                    'count': count,
                    'cves': cves[:5]
                }])

    # Query for frameworks
    frameworks = stats.get('frameworks_detected', {})
    framework_keywords = {
        'Next.js': 'Next.js',
        'React Router RSC': 'React Router',
        'Vite RSC Plugin': 'Vite',
        'RedwoodSDK': 'RedwoodJS',
        'Waku': 'Waku framework',
        'Parcel RSC Plugin': 'Parcel',
    }

    for framework, count in frameworks.items():
        keyword = framework_keywords.get(framework, framework)
        if verbose:
            print(f"[NVD] Querying for: {keyword}")

        cves = correlator.nvd_client.query(keyword, max_results=5)
        nvd_results['total_queries'] += 1

        if cves:
            nvd_results['framework_cves'].extend([{
                'technology': framework,
                'count': count,
                'cves': cves[:5]
            }])

    return nvd_results


def deduplicate_by_hostname(results: list) -> tuple:
    """
    Deduplicate vulnerable results by hostname.

    Args:
        results: List of scan result dictionaries

    Returns:
        Tuple of (unique_vulnerable, duplicate_count)
    """
    seen_hosts = set()
    unique_vulnerable = []
    duplicate_count = 0

    for r in results:
        if not r.get('vulnerable'):
            continue

        try:
            host = urlparse(r.get('url', '')).netloc
        except Exception:
            host = r.get('url', '')

        if host and host not in seen_hosts:
            seen_hosts.add(host)
            unique_vulnerable.append(r)
        elif host:
            duplicate_count += 1

    return unique_vulnerable, duplicate_count


def create_parser():
    """Create argument parser"""
    parser = argparse.ArgumentParser(
        description=f'React2Shell Scanner {VERSION} - Modular Refactored Version',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  # Single target mode
  python -m src.scan -u https://target.com --callback "$CALLBACK_URL"

  # Full scan with callback (RECOMMENDED)
  export CALLBACK_URL="https://webhook.site/YOUR-ID"
  python -m src.scan -f targets.txt --proxy "$PROXY"

  # Safe mode (indicator-only, no RCE testing)
  python -m src.scan -f targets.txt --proxy "$PROXY" --safe-mode

  # Disable specific features
  python -m src.scan -f targets.txt --no-payload-test --no-waf-bypass

Environment Variables:
  PROXY             - Proxy URL (e.g., http://user:pass@p.webshare.io:80)
  CALLBACK_URL      - Webhook URL for RCE verification
  NVD_API_KEY       - NVD API key for CVE correlation
  ANTHROPIC_API_KEY - Anthropic API key for AI-enhanced reports
        """
    )
    
    # Target input (one required)
    parser.add_argument('-f', '--file',
                       help='File containing list of targets')
    parser.add_argument('-u', '--url',
                       help='Single target URL - alternative to -f')
    parser.add_argument('-o', '--output',
                       help='Output file for results')
    parser.add_argument('--format', choices=['json', 'csv', 'txt'], default='json',
                       help='Output format (default: json)')
    parser.add_argument('--researcher', default='apskis',
                       help='Bug bounty handle for X-Bug-Bounty-Handle header')
    
    # Proxy settings
    parser.add_argument('--proxy',
                       help='Single proxy URL (e.g., http://user:pass@p.webshare.io:80)')
    parser.add_argument('--proxy-url',
                       help='Single rotating proxy endpoint')
    parser.add_argument('--proxy-file',
                       help='File containing proxy list (Webshare.io format)')
    parser.add_argument('--no-health-check', action='store_true',
                       help='Skip proxy health check')
    
    # Performance settings
    parser.add_argument('-t', '--threads', type=int, default=5,
                       help='Number of concurrent threads (default: 5)')
    parser.add_argument('--timeout', type=int, default=20,
                       help='Request timeout in seconds (default: 20)')
    
    # Rate limiting
    parser.add_argument('--delay', type=float, default=1.0,
                       help='Base delay between requests (default: 1.0)')
    parser.add_argument('--no-random-delay', action='store_true',
                       help='Disable random delay variation')
    
    # Security options
    parser.add_argument('--verify-ssl', action='store_true',
                       help='Enable SSL certificate verification')
    parser.add_argument('--ca-cert',
                       help='Path to custom CA certificate bundle')
    
    # Logging options
    parser.add_argument('--log-file',
                       help='Log all output to file')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output')
    
    # Bandwidth optimization
    parser.add_argument('--skip-internal', action='store_true', default=True,
                       help='Skip internal domains (enabled by default)')
    parser.add_argument('--no-skip-internal', action='store_true',
                       help='Disable skipping internal domains')
    parser.add_argument('--no-cache', action='store_true',
                       help='Disable response caching')
    
    # CVE correlation
    parser.add_argument('--no-cve-correlation', action='store_true',
                       help='Disable CVE correlation (default: enabled)')
    parser.add_argument('--nvd-api-key',
                       help='NVD API key for CVE lookups')
    
    # Auth bypass
    parser.add_argument('--no-auth-bypass', action='store_true',
                       help='Disable auth bypass testing')
    
    # Payload testing
    parser.add_argument('--callback',
                       help='Callback URL for RCE verification')
    parser.add_argument('--no-payload-test', action='store_true',
                       help='Disable active RCE payload testing')
    parser.add_argument('--no-waf-bypass', action='store_true',
                       help='Disable WAF bypass attempts')
    parser.add_argument('--safe-mode', action='store_true',
                       help='Safe mode: disable ALL active testing')
    parser.add_argument('--waf-junk-size', type=int, default=128,
                       help='WAF bypass junk data size in KB (default: 128)')

    # Report generation
    parser.add_argument('--report-dir',
                       help='Directory to save markdown reports (scan_report.md, linux_hosts.md, etc.)')

    # AI Analysis
    parser.add_argument('--ai-analysis', action='store_true', default=True,
                       help='Enable AI-powered post-scan analysis (default: enabled if ANTHROPIC_API_KEY set)')
    parser.add_argument('--no-ai-analysis', action='store_true',
                       help='Disable AI-powered analysis')
    parser.add_argument('--anthropic-api-key',
                       help='Anthropic API key for AI analysis (or set ANTHROPIC_API_KEY env var)')

    # Scan Modes (--fast, --smart, --thorough)
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument('--fast', action='store_true',
                           help='Fast mode: Static bypasses only, no AI (free, default)')
    mode_group.add_argument('--smart', action='store_true',
                           help='Smart mode: Static first, AI fallback when blocked (recommended, ~$1/1k targets)')
    mode_group.add_argument('--thorough', action='store_true',
                           help='Thorough mode: Full AI assistance (~$5-10/1k targets)')

    # Notifications
    parser.add_argument('--notify',
                       help='Webhook URL for notifications (Discord/Slack). Or set NOTIFY_WEBHOOK env var')

    # Resume/State management
    parser.add_argument('--resume', action='store_true',
                       help='Resume interrupted scan from saved state (auto-detects state file)')
    parser.add_argument('--no-resume', action='store_true',
                       help='Start fresh scan even if state file exists')
    parser.add_argument('--save-interval', type=int, default=10,
                       help='Save state every N targets (default: 10)')

    # Target prioritization
    parser.add_argument('--prioritize', action='store_true',
                       help='Use AI to prioritize targets by vulnerability likelihood (--thorough enables this)')
    parser.add_argument('--no-prioritize', action='store_true',
                       help='Disable target prioritization even in thorough mode')

    # Custom bypass rules
    parser.add_argument('--rules-file',
                       help='Custom bypass rules file (YAML or JSON)')
    parser.add_argument('--init-rules', action='store_true',
                       help='Create example custom_rules.yaml file and exit')

    return parser


def save_results(results, output_format='json', output_file=None):
    """Save scan results to file"""
    if not output_file:
        return

    try:
        if output_format == 'json':
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
        elif output_format == 'txt':
            with open(output_file, 'w', encoding='utf-8') as f:
                for result in results:
                    f.write(f"URL: {result.get('url', 'N/A')}\n")
                    f.write(f"Vulnerable: {result.get('vulnerable', False)}\n")
                    f.write(f"Confidence: {result.get('confidence', 'none')}\n")
                    f.write(f"Score: {result.get('confidence_score', 0)}\n")
                    f.write("-" * 60 + "\n")
        # CSV format can be added later

        print(f"[+] Results saved to: {output_file}")
    except Exception as e:
        print(f"[!] Error saving results: {str(e)}")


def generate_scan_report_markdown(
    results: list,
    stats: dict,
    duration: float,
    nvd_results: dict,
    output_dir: str,
    scan_time: datetime
) -> str:
    """
    Generate a comprehensive markdown report of the scan.

    Args:
        results: List of scan results
        stats: Scanner statistics
        duration: Scan duration in seconds
        nvd_results: NVD CVE correlation results
        output_dir: Directory to save the report
        scan_time: Timestamp of the scan

    Returns:
        Path to the generated report file
    """
    # Prepare data
    vulnerable = [r for r in results if r.get('vulnerable')]
    high_confidence = [r for r in vulnerable if r.get('confidence') == 'high']
    medium_confidence = [r for r in vulnerable if r.get('confidence') == 'medium']
    low_confidence = [r for r in vulnerable if r.get('confidence') == 'low']
    rce_confirmed = [r for r in results if r.get('rce_confirmed')]
    errors = [r for r in results if r.get('error')]

    unique_vulnerable, duplicate_count = deduplicate_by_hostname(results)
    unique_high = [r for r in unique_vulnerable if r.get('confidence') == 'high']
    unique_medium = [r for r in unique_vulnerable if r.get('confidence') == 'medium']

    # CVE mapping for vulnerable versions
    version_cve_map = {
        '19.0.0': 'CVE-2025-55182',
        '19.1.0': 'CVE-2025-55182',
        '19.1.1': 'CVE-2025-55182',
        '19.2.0': 'CVE-2025-55182',
    }

    report_lines = []
    report_lines.append(f"# React2Shell Scan Report")
    report_lines.append(f"")
    report_lines.append(f"**Scan Date:** {scan_time.strftime('%Y-%m-%d %H:%M:%S')}")
    report_lines.append(f"**Scanner Version:** {VERSION}")
    report_lines.append(f"**CVE Target:** CVE-2025-55182 (React Server Components RCE)")
    report_lines.append(f"")
    report_lines.append(f"---")
    report_lines.append(f"")

    # RCE Confirmed Section
    if rce_confirmed:
        report_lines.append(f"## 🚨 RCE CONFIRMED - CRITICAL")
        report_lines.append(f"")
        report_lines.append(f"**{len(rce_confirmed)} target(s) with confirmed remote code execution!**")
        report_lines.append(f"")
        report_lines.append(f"| Target | Endpoint | Payload |")
        report_lines.append(f"|--------|----------|---------|")
        for r in rce_confirmed:
            url = r.get('url', 'N/A')
            endpoint = r.get('rce_test', {}).get('successful_endpoint', 'N/A')
            payload = r.get('rce_test', {}).get('payload_used', 'N/A')
            report_lines.append(f"| {url} | {endpoint} | {payload} |")
        report_lines.append(f"")
        report_lines.append(f"---")
        report_lines.append(f"")

    # Scan Statistics
    report_lines.append(f"## 📊 Scan Statistics")
    report_lines.append(f"")
    report_lines.append(f"| Metric | Value |")
    report_lines.append(f"|--------|-------|")
    report_lines.append(f"| Total Targets Scanned | {len(results)} |")
    report_lines.append(f"| Scan Duration | {duration:.1f} seconds |")
    if results:
        report_lines.append(f"| Average per Target | {duration/len(results):.2f}s |")
    report_lines.append(f"| Total HTTP Requests | {stats.get('requests', 0)} |")

    cache_hits = stats.get('cache_hits', 0)
    total_requests = stats.get('requests', 0)
    if total_requests > 0:
        cache_rate = (cache_hits / total_requests) * 100
        report_lines.append(f"| Cache Hit Rate | {cache_rate:.1f}% ({cache_hits} hits) |")

    skipped_dead = stats.get('skipped_dead', 0)
    skipped_internal = stats.get('skipped_internal', 0)
    proxy_blocked = stats.get('proxy_blocked', 0)
    if skipped_dead or skipped_internal:
        report_lines.append(f"| Skipped (dead/internal) | {skipped_dead + skipped_internal} |")
    if proxy_blocked:
        report_lines.append(f"| Proxy Blocked | {proxy_blocked} |")
    report_lines.append(f"")

    # Vulnerability Summary
    report_lines.append(f"## 🎯 Vulnerability Summary")
    report_lines.append(f"")
    report_lines.append(f"| Category | Count |")
    report_lines.append(f"|----------|-------|")
    report_lines.append(f"| Vulnerable Targets | {len(vulnerable)} ({len(unique_vulnerable)} unique hosts) |")
    if duplicate_count > 0:
        report_lines.append(f"| Duplicates (same host) | {duplicate_count} |")
    report_lines.append(f"| High Confidence | {len(unique_high)} |")
    report_lines.append(f"| Medium Confidence | {len(unique_medium)} |")
    report_lines.append(f"| Low Confidence | {len(low_confidence)} |")
    report_lines.append(f"")

    # OS Fingerprinting Stats
    os_counts = stats.get('os_counts', {})
    os_versions = stats.get('os_versions', {})
    if any(os_counts.values()):
        report_lines.append(f"## 🖥️ OS Fingerprinting")
        report_lines.append(f"")
        report_lines.append(f"### By Type")
        report_lines.append(f"")
        report_lines.append(f"| OS Type | Count |")
        report_lines.append(f"|---------|-------|")
        for os_name, count in os_counts.items():
            if count > 0:
                report_lines.append(f"| {os_name.capitalize()} | {count} |")
        report_lines.append(f"")

        if os_versions:
            report_lines.append(f"### By Version")
            report_lines.append(f"")
            report_lines.append(f"| Version | Count |")
            report_lines.append(f"|---------|-------|")
            for version, count in sorted(os_versions.items(), key=lambda x: -x[1]):
                report_lines.append(f"| {version} | {count} |")
            report_lines.append(f"")

    # React Versions & CVEs
    react_versions = stats.get('react_versions', {})
    if react_versions:
        report_lines.append(f"## ⚛️ React Versions Detected")
        report_lines.append(f"")
        report_lines.append(f"| Version | Count | CVE |")
        report_lines.append(f"|---------|-------|-----|")
        for version, count in sorted(react_versions.items()):
            ver_match = re.search(r'19\.\d+\.\d+', version)
            ver_num = ver_match.group(0) if ver_match else version
            cve = version_cve_map.get(ver_num, '-')
            report_lines.append(f"| {ver_num} | {count} | {cve} |")
        report_lines.append(f"")

    # Frameworks Detected
    frameworks = stats.get('frameworks_detected', {})
    if frameworks:
        report_lines.append(f"## 📦 Frameworks Detected")
        report_lines.append(f"")
        report_lines.append(f"| Framework | Count |")
        report_lines.append(f"|-----------|-------|")
        for framework, count in sorted(frameworks.items()):
            report_lines.append(f"| {framework} | {count} |")
        report_lines.append(f"")

    # Auth Bypass Stats
    auth_attempts = stats.get('auth_bypass_attempts', 0)
    auth_successes = stats.get('auth_bypass_successes', 0)
    auth_blocks = stats.get('auth_bypass_blocks', 0)
    if auth_attempts > 0:
        report_lines.append(f"## 🔓 Auth Bypass Testing")
        report_lines.append(f"")
        report_lines.append(f"| Metric | Value |")
        report_lines.append(f"|--------|-------|")
        report_lines.append(f"| Total Attempts | {auth_attempts} |")
        report_lines.append(f"| Successful Bypasses | {auth_successes} |")
        report_lines.append(f"| Blocked (401/403) | {auth_blocks} |")
        report_lines.append(f"")

    # WAF Bypass Stats
    waf_blocks = stats.get('waf_bypass_blocks', 0)
    if waf_blocks > 0:
        report_lines.append(f"## 🛡️ WAF Encounters")
        report_lines.append(f"")
        report_lines.append(f"| Metric | Value |")
        report_lines.append(f"|--------|-------|")
        report_lines.append(f"| WAF Blocks | {waf_blocks} |")
        report_lines.append(f"")

    # NVD CVE Results
    if nvd_results:
        total_cves = (
            sum(len(t['cves']) for t in nvd_results.get('os_cves', [])) +
            sum(len(t['cves']) for t in nvd_results.get('react_cves', [])) +
            sum(len(t['cves']) for t in nvd_results.get('framework_cves', []))
        )
        if total_cves > 0:
            # Build technology -> hosts mapping
            os_hosts = {}  # os_version -> [urls]
            react_hosts = {}  # react_version -> [urls]
            framework_hosts = {}  # framework -> [urls]

            for r in results:
                url = r.get('url', 'N/A')
                os_info = r.get('os_info') or {}
                os_version = os_info.get('version') or os_info.get('type')
                if os_version:
                    if os_version not in os_hosts:
                        os_hosts[os_version] = []
                    os_hosts[os_version].append(url)

                findings = r.get('findings') or {}
                react_ver = findings.get('react_version')
                if react_ver:
                    if react_ver not in react_hosts:
                        react_hosts[react_ver] = []
                    react_hosts[react_ver].append(url)

                framework = findings.get('framework')
                if framework:
                    if framework not in framework_hosts:
                        framework_hosts[framework] = []
                    framework_hosts[framework].append(url)

            report_lines.append(f"## 🔒 NVD CVE Correlation")
            report_lines.append(f"")
            report_lines.append(f"**Total CVEs Found:** {total_cves}")
            report_lines.append(f"")

            # OS CVEs
            if nvd_results.get('os_cves'):
                report_lines.append(f"### OS/Server CVEs")
                report_lines.append(f"")
                for entry in nvd_results['os_cves']:
                    tech = entry['technology']
                    affected = os_hosts.get(tech, [])
                    report_lines.append(f"#### {tech}")
                    report_lines.append(f"")
                    report_lines.append(f"**Affected Hosts ({len(affected)}):** {', '.join(affected[:5])}" + (" ..." if len(affected) > 5 else ""))
                    report_lines.append(f"")
                    report_lines.append(f"| CVE ID | Severity | CVSS | Description |")
                    report_lines.append(f"|--------|----------|------|-------------|")
                    for cve in entry['cves'][:5]:
                        severity = cve.get('severity', 'UNKNOWN')
                        cvss = cve.get('cvss', 'N/A')
                        desc = cve.get('description', '')[:80].replace('|', '\\|')
                        report_lines.append(f"| {cve['id']} | {severity} | {cvss} | {desc}... |")
                    report_lines.append(f"")

            # React/Next.js CVEs
            if nvd_results.get('react_cves'):
                report_lines.append(f"### React/Next.js CVEs")
                report_lines.append(f"")
                for entry in nvd_results['react_cves']:
                    tech = entry['technology']
                    # Match by version number
                    affected = []
                    for ver, hosts in react_hosts.items():
                        if tech.replace('React ', '') in ver:
                            affected.extend(hosts)
                    report_lines.append(f"#### {tech}")
                    report_lines.append(f"")
                    report_lines.append(f"**Affected Hosts ({len(affected)}):** {', '.join(affected[:5])}" + (" ..." if len(affected) > 5 else ""))
                    report_lines.append(f"")
                    report_lines.append(f"| CVE ID | Severity | CVSS | Description |")
                    report_lines.append(f"|--------|----------|------|-------------|")
                    for cve in entry['cves'][:5]:
                        severity = cve.get('severity', 'UNKNOWN')
                        cvss = cve.get('cvss', 'N/A')
                        desc = cve.get('description', '')[:80].replace('|', '\\|')
                        report_lines.append(f"| {cve['id']} | {severity} | {cvss} | {desc}... |")
                    report_lines.append(f"")

            # Framework CVEs
            if nvd_results.get('framework_cves'):
                report_lines.append(f"### Framework CVEs")
                report_lines.append(f"")
                for entry in nvd_results['framework_cves']:
                    tech = entry['technology']
                    affected = framework_hosts.get(tech, [])
                    report_lines.append(f"#### {tech}")
                    report_lines.append(f"")
                    report_lines.append(f"**Affected Hosts ({len(affected)}):** {', '.join(affected[:5])}" + (" ..." if len(affected) > 5 else ""))
                    report_lines.append(f"")
                    report_lines.append(f"| CVE ID | Severity | CVSS | Description |")
                    report_lines.append(f"|--------|----------|------|-------------|")
                    for cve in entry['cves'][:5]:
                        severity = cve.get('severity', 'UNKNOWN')
                        cvss = cve.get('cvss', 'N/A')
                        desc = cve.get('description', '')[:80].replace('|', '\\|')
                        report_lines.append(f"| {cve['id']} | {severity} | {cvss} | {desc}... |")
                    report_lines.append(f"")

    # Errors
    if errors:
        report_lines.append(f"## ⚠️ Errors")
        report_lines.append(f"")
        report_lines.append(f"**Failed/Timeout:** {len(errors)}")
        report_lines.append(f"")

    # Vulnerable Targets List
    if unique_vulnerable:
        report_lines.append(f"## 📋 Vulnerable Targets")
        report_lines.append(f"")
        report_lines.append(f"| URL | Confidence | Score | OS | React Version |")
        report_lines.append(f"|-----|------------|-------|----|--------------| ")
        for r in unique_vulnerable:
            url = r.get('url', 'N/A')
            confidence = r.get('confidence', 'N/A')
            score = r.get('confidence_score', 0)
            os_info = r.get('os_info', {})
            os_version = os_info.get('version', os_info.get('type', 'Unknown'))
            react_ver = r.get('findings', {}).get('react_version', 'N/A')
            report_lines.append(f"| {url} | {confidence} | {score} | {os_version} | {react_ver} |")
        report_lines.append(f"")

    # Write report
    os.makedirs(output_dir, exist_ok=True)
    report_path = os.path.join(output_dir, 'scan_report.md')
    with open(report_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(report_lines))

    return report_path


def generate_os_host_files(results: list, output_dir: str) -> dict:
    """
    Generate OS-specific host markdown files.

    Args:
        results: List of scan results
        output_dir: Directory to save the host files

    Returns:
        Dictionary with paths to generated files
    """
    # Categorize hosts by OS
    linux_hosts = []
    windows_hosts = []
    other_hosts = []

    for r in results:
        os_info = r.get('os_info') or {}
        os_type = os_info.get('type') or 'unknown'
        os_version = os_info.get('version') or 'Unknown'

        host_entry = {
            'url': r.get('url', 'N/A'),
            'os_type': os_type,
            'os_version': os_version,
            'vulnerable': r.get('vulnerable', False),
            'confidence': r.get('confidence', 'none'),
            'confidence_score': r.get('confidence_score', 0),
            'react_version': r.get('findings', {}).get('react_version', 'N/A'),
            'framework': r.get('findings', {}).get('framework', 'N/A'),
            'rce_confirmed': r.get('rce_confirmed', False),
        }

        if os_type == 'linux':
            linux_hosts.append(host_entry)
        elif os_type == 'windows':
            windows_hosts.append(host_entry)
        else:
            other_hosts.append(host_entry)

    os.makedirs(output_dir, exist_ok=True)
    generated_files = {}

    # Generate Linux hosts file
    if linux_hosts:
        linux_path = os.path.join(output_dir, 'linux_hosts.md')
        with open(linux_path, 'w', encoding='utf-8') as f:
            f.write("# Linux Hosts\n\n")
            f.write(f"**Total Hosts:** {len(linux_hosts)}\n")
            f.write(f"**Vulnerable:** {sum(1 for h in linux_hosts if h['vulnerable'])}\n\n")

            # Group by version
            versions = {}
            for h in linux_hosts:
                v = h['os_version']
                if v not in versions:
                    versions[v] = []
                versions[v].append(h)

            for version in sorted(versions.keys()):
                hosts = versions[version]
                f.write(f"## {version}\n\n")
                f.write(f"**Count:** {len(hosts)}\n\n")
                f.write("| URL | Vulnerable | Confidence | React Version | RCE Confirmed |\n")
                f.write("|-----|------------|------------|---------------|---------------|\n")
                for h in hosts:
                    vuln = '✅' if h['vulnerable'] else '❌'
                    rce = '🚨' if h['rce_confirmed'] else '-'
                    f.write(f"| {h['url']} | {vuln} | {h['confidence']} | {h['react_version']} | {rce} |\n")
                f.write("\n")

        generated_files['linux'] = linux_path

    # Generate Windows hosts file
    if windows_hosts:
        windows_path = os.path.join(output_dir, 'windows_hosts.md')
        with open(windows_path, 'w', encoding='utf-8') as f:
            f.write("# Windows Hosts\n\n")
            f.write(f"**Total Hosts:** {len(windows_hosts)}\n")
            f.write(f"**Vulnerable:** {sum(1 for h in windows_hosts if h['vulnerable'])}\n\n")

            # Group by version
            versions = {}
            for h in windows_hosts:
                v = h['os_version']
                if v not in versions:
                    versions[v] = []
                versions[v].append(h)

            for version in sorted(versions.keys()):
                hosts = versions[version]
                f.write(f"## {version}\n\n")
                f.write(f"**Count:** {len(hosts)}\n\n")
                f.write("| URL | Vulnerable | Confidence | React Version | RCE Confirmed |\n")
                f.write("|-----|------------|------------|---------------|---------------|\n")
                for h in hosts:
                    vuln = '✅' if h['vulnerable'] else '❌'
                    rce = '🚨' if h['rce_confirmed'] else '-'
                    f.write(f"| {h['url']} | {vuln} | {h['confidence']} | {h['react_version']} | {rce} |\n")
                f.write("\n")

        generated_files['windows'] = windows_path

    # Generate Other hosts file
    if other_hosts:
        other_path = os.path.join(output_dir, 'other_hosts.md')
        with open(other_path, 'w', encoding='utf-8') as f:
            f.write("# Other/Unknown OS Hosts\n\n")
            f.write(f"**Total Hosts:** {len(other_hosts)}\n")
            f.write(f"**Vulnerable:** {sum(1 for h in other_hosts if h['vulnerable'])}\n\n")

            # Group by version/type
            versions = {}
            for h in other_hosts:
                v = h['os_version'] if h['os_version'] != 'Unknown' else h['os_type']
                if v not in versions:
                    versions[v] = []
                versions[v].append(h)

            for version in sorted(versions.keys()):
                hosts = versions[version]
                f.write(f"## {version}\n\n")
                f.write(f"**Count:** {len(hosts)}\n\n")
                f.write("| URL | Vulnerable | Confidence | React Version | RCE Confirmed |\n")
                f.write("|-----|------------|------------|---------------|---------------|\n")
                for h in hosts:
                    vuln = '✅' if h['vulnerable'] else '❌'
                    rce = '🚨' if h['rce_confirmed'] else '-'
                    f.write(f"| {h['url']} | {vuln} | {h['confidence']} | {h['react_version']} | {rce} |\n")
                f.write("\n")

        generated_files['other'] = other_path

    return generated_files


def main():
    """Main CLI entry point"""
    parser = create_parser()
    args = parser.parse_args()

    # Handle --init-rules (create example file and exit)
    if args.init_rules:
        output_path = create_example_rules_file('custom_rules.yaml')
        print(f"[+] Created example rules file: {output_path}")
        print(f"[+] Edit this file to add your custom bypass rules")
        print(f"[+] Use --rules-file custom_rules.yaml to load them")
        return

    # Validate target input
    if not args.file and not args.url:
        parser.error("Either -f/--file or -u/--url is required")
    if args.file and args.url:
        parser.error("Cannot use both -f/--file and -u/--url - choose one")
    
    # Handle single target mode
    single_target_mode = False
    temp_file = None
    if args.url:
        single_target_mode = True
        temp_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
        temp_file.write(args.url.strip() + '\n')
        temp_file.close()
        args.file = temp_file.name
    
    # Set up logging
    log_writer = None
    if args.log_file:
        log_writer = LogWriter(args.log_file)
        sys.stdout = log_writer
        print(f"[+] Logging to file: {args.log_file}")
    
    # Print banner
    print(f"""
╔══════════════════════════════════════════════════════════════════════╗
║                    React2Shell Scanner {VERSION}                       ║
║                      CVE-2025-55182 Detector                         ║
╠══════════════════════════════════════════════════════════════════════╣
║  🎯 RCE Payloads  │  🔍 OS Fingerprint  │  🛡️ WAF Bypass  │  🔓 Auth  ║
╚══════════════════════════════════════════════════════════════════════╝
    """)

    if single_target_mode:
        print(f"[SINGLE TARGET MODE] Testing: {args.url}")
    
    if args.safe_mode:
        print("[SAFE MODE] Active testing disabled - indicator-only scan")
    else:
        print("[AGGRESSIVE MODE] RCE payload testing ENABLED")
    
    if args.researcher:
        print(f"[+] Researcher: {args.researcher}")
    
    # Log IP addresses
    local_ip = get_local_ip()
    print(f"[+] Local IP: {local_ip}")
    
    # Initialize proxy manager
    # Priority: PROXY env var first, then command-line args
    proxy_manager = None
    env_proxy = os.environ.get('PROXY')
    
    if env_proxy:
        # Environment variable has highest priority
        proxy_manager = ProxyManager(
            proxy_url=env_proxy,
            check_health=False
        )
        print(f"[+] Using proxy from environment: {mask_credentials(env_proxy)}")
    elif args.proxy:
        proxy_manager = ProxyManager(
            proxy_url=args.proxy,
            check_health=False
        )
        print(f"[+] Using rotating proxy: {mask_credentials(args.proxy)}")
    elif args.proxy_url:
        proxy_manager = ProxyManager(
            proxy_url=args.proxy_url,
            check_health=False
        )
        print(f"[+] Using rotating proxy endpoint")
    elif args.proxy_file:
        proxy_manager = ProxyManager(
            proxy_file=args.proxy_file,
            check_health=not args.no_health_check
        )
        if not proxy_manager.proxies and not proxy_manager.rotating_proxy:
            print("[!] No working proxies available. Exiting.")
            return
        if proxy_manager.proxies:
            print(f"[+] Using {len(proxy_manager.proxies)} proxies for rotation")
    else:
        print("[*] No proxy specified, running without proxies")
    
    # Get public IP
    proxies = None
    if proxy_manager:
        # Use get_proxy() method which returns proper dict format
        proxies = proxy_manager.get_proxy()
    public_ip = get_public_ip(proxies=proxies)
    print(f"[+] Public IP (exit node): {public_ip}")
    
    # Display NVD API key (masked)
    nvd_api_key = args.nvd_api_key or os.environ.get('NVD_API_KEY')
    if nvd_api_key:
        masked_nvd_key = mask_api_key(nvd_api_key)
        print(f"[+] Using NVD API key: {masked_nvd_key}")
    else:
        print(f"[*] NVD API key: not set (using local CVE database)")
    
    # Display callback URL
    callback_url = args.callback or os.environ.get('CALLBACK_URL')
    if callback_url:
        print(f"[+] Using callback URL: {callback_url}")
    else:
        print(f"[*] Callback URL: not set (use --callback or CALLBACK_URL env var)")

    # Display Anthropic API key status (for AI-enhanced reports)
    anthropic_key = os.environ.get('ANTHROPIC_API_KEY')
    if anthropic_key:
        masked_key = mask_api_key(anthropic_key)
        print(f"[+] Anthropic API key: {masked_key} (AI reports available)")
    else:
        print(f"[*] Anthropic API key: not set (use ANTHROPIC_API_KEY for AI reports)")

    print()
    
    # Determine settings
    skip_internal = not args.no_skip_internal
    enable_auth_bypass = not args.no_auth_bypass
    enable_payload_test = not args.no_payload_test and not args.safe_mode
    enable_waf_bypass = not args.no_waf_bypass and not args.safe_mode
    enable_cve_correlation = not args.no_cve_correlation

    # Determine scan mode
    if args.thorough:
        scan_mode = 'thorough'
    elif args.smart:
        scan_mode = 'smart'
    else:
        scan_mode = 'fast'  # Default

    # Initialize notifier (Discord/Slack webhooks)
    notifier = None
    notify_webhook = args.notify or os.environ.get('NOTIFY_WEBHOOK')
    if notify_webhook:
        notifier = Notifier(
            webhook_url=notify_webhook,
            verbose=args.verbose
        )
        print(f"[+] Notifications enabled: {notifier.webhook_type}")

    # Load custom bypass rules
    custom_rules = CustomRulesLoader(
        rules_file=args.rules_file,
        verbose=args.verbose
    )
    if custom_rules.has_rules():
        stats = custom_rules.get_stats()
        print(f"[+] Custom rules loaded from: {stats['loaded_from']}")
        if stats['waf_bypasses']:
            print(f"    WAF bypasses: {stats['waf_bypasses']}")
        if stats['auth_bypasses']:
            print(f"    Auth bypasses: {stats['auth_bypasses']}")
        if stats['payloads']:
            print(f"    Custom payloads: {stats['payloads']}")

    # Initialize scanner
    scanner = ReactScanner(
        timeout=args.timeout,
        threads=args.threads,
        verbose=args.verbose,
        delay=args.delay,
        random_delay=not args.no_random_delay,
        proxy_manager=proxy_manager,
        verify_ssl=args.verify_ssl,
        ca_cert=args.ca_cert,
        skip_internal=skip_internal,
        enable_cache=not args.no_cache,
        enable_auth_bypass=enable_auth_bypass,
        enable_payload_test=enable_payload_test,
        enable_waf_bypass=enable_waf_bypass,
        callback_url=callback_url,
        safe_mode=args.safe_mode,
        enable_cve_correlation=enable_cve_correlation,
        researcher=args.researcher,
        log_file=args.log_file,
        mode=scan_mode,
        notifier=notifier
    )
    
    # Show settings
    print(f"[+] Scan mode: {scan_mode}")
    print(f"[+] Bandwidth optimization: {'enabled' if not args.no_cache else 'disabled'}")
    print(f"[+] Skip internal domains: {'enabled' if skip_internal else 'disabled'}")
    print(f"[+] Auth bypass testing: {'enabled' if enable_auth_bypass else 'disabled'}")
    print(f"[+] RCE payload testing: {'enabled' if enable_payload_test else 'disabled'}")
    print(f"[+] WAF bypass: {'enabled' if enable_waf_bypass else 'disabled'}")
    print(f"[+] CVE correlation: {'enabled' if enable_cve_correlation else 'disabled'}")
    
    if args.ca_cert:
        if os.path.exists(args.ca_cert):
            print(f"[+] Using custom CA certificate: {args.ca_cert}")
        else:
            print(f"[!] Warning: CA certificate file not found: {args.ca_cert}")

    # State management for resume capability
    state_manager = None
    previous_results = []

    # Determine program name from file or URL
    program_name = "scan"
    if args.file:
        program_name = os.path.basename(args.file).replace('.txt', '').replace('_', '-')
    elif args.url:
        try:
            program_name = urlparse(args.url).netloc.replace('.', '-')
        except Exception:
            pass

    # Check for resume capability
    if args.report_dir and not args.no_resume:
        # Check if state file exists
        state_file = find_resumable_state(args.report_dir)

        if state_file and (args.resume or os.path.exists(state_file)):
            state_info = load_state_info(state_file)
            if state_info:
                print(f"\n[STATE] Found resumable scan state:")
                print(f"[STATE]   Program: {state_info.get('program_name')}")
                print(f"[STATE]   Saved at: {state_info.get('saved_at')}")
                print(f"[STATE]   Completed: {state_info.get('completed')} targets")
                print(f"[STATE]   Failed: {state_info.get('failed')} targets")

                if args.resume:
                    # Initialize state manager for resume
                    state_manager = ScanStateManager(
                        output_dir=args.report_dir,
                        program_name=program_name,
                        save_interval=args.save_interval,
                        verbose=args.verbose
                    )
                    print(f"[STATE] Resuming from saved state...")
                else:
                    print(f"[STATE] Use --resume to continue from this state, or --no-resume to start fresh")
        else:
            # Fresh scan with state saving
            state_manager = ScanStateManager(
                output_dir=args.report_dir,
                program_name=program_name,
                save_interval=args.save_interval,
                verbose=args.verbose
            )
            print(f"[+] State saving enabled (every {args.save_interval} targets)")

    # Scan targets
    start_time = datetime.now()

    # Read all targets from file first
    all_targets = []
    try:
        with open(args.file, 'r', encoding='utf-8') as f:
            all_targets = [line.strip() for line in f if line.strip()]
    except Exception as e:
        print(f"[!] Error reading file: {e}")
        return

    print(f"[+] Total targets in file: {len(all_targets)}")

    # Target prioritization (AI ranks targets by vulnerability likelihood)
    mode_config = ScanMode.get_config(scan_mode)
    enable_prioritize = (
        args.prioritize or
        (mode_config.get('ai_target_prioritize') and not args.no_prioritize)
    )

    if enable_prioritize and len(all_targets) > 3:
        print(f"\n[+] Prioritizing targets using AI...")
        prioritization_advisor = AIAdvisor(verbose=args.verbose)

        if prioritization_advisor.enabled:
            prioritized = prioritization_advisor.prioritize_targets(
                all_targets,
                program_context=program_name
            )

            # Reorder all_targets based on priority
            url_to_priority = {p['url']: p for p in prioritized}
            all_targets = [p['url'] for p in prioritized]

            # Show priority distribution
            high_priority = len([p for p in prioritized if p.get('priority', 0) >= 7])
            medium_priority = len([p for p in prioritized if 4 <= p.get('priority', 0) < 7])
            low_priority = len([p for p in prioritized if p.get('priority', 0) < 4])

            print(f"[+] Priority distribution:")
            print(f"    High (7-10):   {high_priority} targets")
            print(f"    Medium (4-6):  {medium_priority} targets")
            print(f"    Low (1-3):     {low_priority} targets")
            print(f"[+] Targets reordered by vulnerability likelihood")
        else:
            print(f"[!] AI not available for prioritization (ANTHROPIC_API_KEY not set)")

    # If state manager is active, initialize and get remaining targets
    targets_to_scan = all_targets
    if state_manager:
        scan_config = {
            'mode': scan_mode,
            'safe_mode': args.safe_mode,
            'enable_payload_test': enable_payload_test,
            'enable_waf_bypass': enable_waf_bypass,
        }
        targets_to_scan = state_manager.initialize(all_targets, scan_config)
        previous_results = state_manager.results.copy()

        if len(targets_to_scan) < len(all_targets):
            print(f"[STATE] Skipping {len(all_targets) - len(targets_to_scan)} already-processed targets")
            print(f"[STATE] Remaining targets: {len(targets_to_scan)}")

    if not targets_to_scan:
        print("[+] All targets already processed!")
        results = previous_results
    else:
        # Write remaining targets to temp file for scanner
        temp_targets_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
        for target in targets_to_scan:
            temp_targets_file.write(target + '\n')
        temp_targets_file.close()

        # Run scanner on remaining targets
        new_results = scanner.scan_from_file(temp_targets_file.name)

        # Record results to state manager
        if state_manager:
            for result in new_results:
                url = result.get('url', '')
                has_error = bool(result.get('error'))
                state_manager.record_result(url, result, success=not has_error)
            # Save final state
            state_manager.finalize()

        # Merge with previous results
        results = previous_results + new_results

        # Clean up temp file
        try:
            os.unlink(temp_targets_file.name)
        except Exception:
            pass

    end_time = datetime.now()
    duration = (end_time - start_time).total_seconds()
    
    # Print summary
    vulnerable = [r for r in results if r.get('vulnerable')]
    high_confidence = [r for r in vulnerable if r.get('confidence') == 'high']
    medium_confidence = [r for r in vulnerable if r.get('confidence') == 'medium']
    low_confidence = [r for r in vulnerable if r.get('confidence') == 'low']
    rce_confirmed = [r for r in results if r.get('rce_confirmed')]
    errors = [r for r in results if r.get('error')]

    # Deduplicate by hostname
    unique_vulnerable, duplicate_count = deduplicate_by_hostname(results)
    unique_high = [r for r in unique_vulnerable if r.get('confidence') == 'high']
    unique_medium = [r for r in unique_vulnerable if r.get('confidence') == 'medium']

    stats = scanner.get_stats()

    # Query NVD for detected technologies if API key is available
    nvd_results = None
    if enable_cve_correlation and nvd_api_key:
        print("\n[+] Querying NVD for detected technologies...")
        correlator = CVECorrelator(api_key=nvd_api_key)
        nvd_results = query_nvd_for_technologies(correlator, stats, verbose=args.verbose)
        print(f"[+] NVD queries completed: {nvd_results.get('total_queries', 0)} queries")

    print("\n" + "═" * 70)
    print("                         SCAN SUMMARY")
    print("═" * 70)

    # RCE Confirmed Section (most critical)
    if rce_confirmed:
        print(f"\n🚨 [RCE CONFIRMED] {len(rce_confirmed)} target(s) - CRITICAL!")
        print("─" * 50)
        for r in rce_confirmed:
            endpoint = r.get('rce_test', {}).get('successful_endpoint', 'N/A')
            payload = r.get('rce_test', {}).get('payload_used', 'N/A')
            print(f"  💀 {r.get('url')}")
            print(f"     └─ Endpoint: {endpoint} | Payload: {payload}")
        print()

    # Scan Statistics
    print("📊 SCAN STATISTICS")
    print("─" * 50)
    print(f"  Total Targets Scanned:   {len(results)}")
    print(f"  Scan Duration:           {duration:.1f} seconds")
    if results:
        print(f"  Average per Target:      {duration/len(results):.2f}s")
    print(f"  Total HTTP Requests:     {stats.get('requests', 0)}")

    # Cache efficiency
    cache_hits = stats.get('cache_hits', 0)
    total_requests = stats.get('requests', 0)
    if total_requests > 0:
        cache_rate = (cache_hits / total_requests) * 100
        print(f"  Cache Hit Rate:          {cache_rate:.1f}% ({cache_hits} hits)")

    # Skipped stats
    skipped_dead = stats.get('skipped_dead', 0)
    skipped_internal = stats.get('skipped_internal', 0)
    proxy_blocked = stats.get('proxy_blocked', 0)
    if skipped_dead or skipped_internal or proxy_blocked:
        print(f"  Skipped (dead/internal): {skipped_dead + skipped_internal}")
        if proxy_blocked:
            print(f"  Proxy Blocked:           {proxy_blocked}")

    # Vulnerability Summary
    print(f"\n🎯 VULNERABILITY SUMMARY")
    print("─" * 50)
    print(f"  Vulnerable Targets:      {len(vulnerable)} ({len(unique_vulnerable)} unique hosts)")
    if duplicate_count > 0:
        print(f"  Duplicates (same host):  {duplicate_count}")
    print(f"    ├─ High Confidence:    {len(unique_high)}")
    print(f"    ├─ Medium Confidence:  {len(unique_medium)}")
    print(f"    └─ Low Confidence:     {len(low_confidence)}")

    # OS Fingerprinting Stats
    os_counts = stats.get('os_counts', {})
    os_versions = stats.get('os_versions', {})
    if any(os_counts.values()):
        print(f"\n🖥️ OS FINGERPRINTING")
        print("─" * 50)
        print("  By Type:")
        for os_name, count in os_counts.items():
            if count > 0:
                print(f"    {os_name.capitalize():16} {count}")
        if os_versions:
            print("  By Version:")
            for version, count in sorted(os_versions.items(), key=lambda x: -x[1]):
                print(f"    {version:24} x{count}")

    # React Versions & CVEs
    react_versions = stats.get('react_versions', {})
    if react_versions:
        # CVE mapping for vulnerable versions
        version_cve_map = {
            '19.0.0': 'CVE-2025-55182',
            '19.1.0': 'CVE-2025-55182',
            '19.1.1': 'CVE-2025-55182',
            '19.2.0': 'CVE-2025-55182',
        }
        print(f"\n⚛️ REACT VERSIONS DETECTED")
        print("─" * 50)
        for version, count in sorted(react_versions.items()):
            # Extract version number from pattern like '"react":"19.0.0"'
            ver_match = re.search(r'19\.\d+\.\d+', version)
            ver_num = ver_match.group(0) if ver_match else version
            cve = version_cve_map.get(ver_num, '')
            if cve:
                print(f"  {ver_num:12} x{count:3}  ⚠️ {cve}")
            else:
                print(f"  {ver_num:12} x{count:3}")

    # Frameworks Detected
    frameworks = stats.get('frameworks_detected', {})
    if frameworks:
        print(f"\n📦 FRAMEWORKS DETECTED")
        print("─" * 50)
        for framework, count in sorted(frameworks.items()):
            print(f"  {framework:25} x{count}")

    # Auth Bypass Stats
    auth_attempts = stats.get('auth_bypass_attempts', 0)
    auth_successes = stats.get('auth_bypass_successes', 0)
    auth_blocks = stats.get('auth_bypass_blocks', 0)
    if auth_attempts > 0:
        print(f"\n🔓 AUTH BYPASS TESTING")
        print("─" * 50)
        print(f"  Total Attempts:          {auth_attempts}")
        print(f"  Successful Bypasses:     {auth_successes}")
        print(f"  Blocked (401/403):       {auth_blocks}")

    # WAF Bypass Stats
    waf_blocks = stats.get('waf_bypass_blocks', 0)
    if waf_blocks > 0:
        print(f"\n🛡️ WAF ENCOUNTERS")
        print("─" * 50)
        print(f"  WAF Blocks:              {waf_blocks}")

    # AI Stats (if available)
    ai_stats = stats.get('ai_stats')
    if ai_stats:
        print(f"\n🤖 AI ADVISOR STATS")
        print("─" * 50)
        print(f"  Scan Mode:               {stats.get('scan_mode', 'fast')}")
        print(f"  AI API Calls:            {ai_stats.get('api_calls', 0)}")
        print(f"  Successful Suggestions:  {ai_stats.get('successful_suggestions', 0)}")
        print(f"  Estimated Cost:          {ai_stats.get('estimated_cost', '$0.00')}")

    # NVD CVE Results
    if nvd_results:
        total_cves = (
            sum(len(t['cves']) for t in nvd_results.get('os_cves', [])) +
            sum(len(t['cves']) for t in nvd_results.get('react_cves', [])) +
            sum(len(t['cves']) for t in nvd_results.get('framework_cves', []))
        )
        if total_cves > 0:
            print(f"\n🔒 NVD CVE CORRELATION")
            print("─" * 50)
            print(f"  Total CVEs Found:        {total_cves}")

            # OS CVEs
            if nvd_results.get('os_cves'):
                print(f"\n  OS/Server CVEs:")
                for entry in nvd_results['os_cves']:
                    print(f"    {entry['technology']}:")
                    for cve in entry['cves'][:3]:  # Top 3 per technology
                        severity = cve.get('severity', 'UNKNOWN')
                        cvss = cve.get('cvss', 'N/A')
                        desc = cve.get('description', '')[:60]
                        print(f"      • {cve['id']} [{severity}] CVSS:{cvss}")
                        if desc:
                            print(f"        {desc}...")

            # React/Next.js CVEs
            if nvd_results.get('react_cves'):
                print(f"\n  React/Next.js CVEs:")
                for entry in nvd_results['react_cves']:
                    print(f"    {entry['technology']}:")
                    for cve in entry['cves'][:3]:
                        severity = cve.get('severity', 'UNKNOWN')
                        cvss = cve.get('cvss', 'N/A')
                        desc = cve.get('description', '')[:60]
                        print(f"      • {cve['id']} [{severity}] CVSS:{cvss}")
                        if desc:
                            print(f"        {desc}...")

            # Framework CVEs
            if nvd_results.get('framework_cves'):
                print(f"\n  Framework CVEs:")
                for entry in nvd_results['framework_cves']:
                    print(f"    {entry['technology']}:")
                    for cve in entry['cves'][:3]:
                        severity = cve.get('severity', 'UNKNOWN')
                        cvss = cve.get('cvss', 'N/A')
                        desc = cve.get('description', '')[:60]
                        print(f"      • {cve['id']} [{severity}] CVSS:{cvss}")
                        if desc:
                            print(f"        {desc}...")

    # Errors
    if errors:
        print(f"\n⚠️ ERRORS")
        print("─" * 50)
        print(f"  Failed/Timeout:          {len(errors)}")

    print("\n" + "═" * 70)

    # Save results
    if args.output:
        save_results(results, args.format, args.output)

    # Generate markdown reports
    if args.report_dir:
        print(f"\n[+] Generating markdown reports...")

        # Generate main scan report
        report_path = generate_scan_report_markdown(
            results=results,
            stats=stats,
            duration=duration,
            nvd_results=nvd_results,
            output_dir=args.report_dir,
            scan_time=start_time
        )
        print(f"[+] Scan report: {report_path}")

        # Generate OS-specific host files
        os_files = generate_os_host_files(results, args.report_dir)
        for os_type, filepath in os_files.items():
            print(f"[+] {os_type.capitalize()} hosts: {filepath}")

        print(f"[+] All reports saved to: {args.report_dir}/")

    # AI-Powered Post-Scan Analysis
    enable_ai_analysis = args.ai_analysis and not args.no_ai_analysis
    anthropic_key = args.anthropic_api_key or os.environ.get('ANTHROPIC_API_KEY')

    if enable_ai_analysis and anthropic_key and args.report_dir:
        print(f"\n[+] Generating AI-powered analysis...")
        ai_enhancer = AIReportEnhancer(api_key=anthropic_key)

        if ai_enhancer.is_available:
            # Build summary stats for the AI
            summary_stats = {
                'total_targets': len(results),
                'vulnerable_count': len(vulnerable),
                'rce_confirmed_count': len(rce_confirmed),
                'indicator_count': len(vulnerable) - len(rce_confirmed),
                'high_confidence_count': len(high_confidence),
                'medium_confidence_count': len(medium_confidence),
                'low_confidence_count': len(low_confidence),
                'cve_count': len(stats.get('react_versions', {})),
                'os_counts': stats.get('os_counts', {}),
                'frameworks_detected': stats.get('frameworks_detected', {}),
            }

            # Generate AI analysis
            analysis = ai_enhancer.generate_post_scan_analysis(results, summary_stats)

            if analysis:
                analysis_path = os.path.join(args.report_dir, 'ai_analysis.md')
                with open(analysis_path, 'w', encoding='utf-8') as f:
                    f.write(f"# AI-Powered Post-Scan Analysis\n\n")
                    f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"**Model:** Claude (Anthropic)\n\n")
                    f.write(f"---\n\n")
                    f.write(analysis)
                print(f"[+] AI analysis: {analysis_path}")
            else:
                print(f"[!] AI analysis generation returned empty result")
        else:
            print(f"[!] AI analysis unavailable (check anthropic package: pip install anthropic)")
    elif enable_ai_analysis and not anthropic_key:
        print(f"[*] AI analysis skipped (set ANTHROPIC_API_KEY or use --anthropic-api-key)")
    elif enable_ai_analysis and not args.report_dir:
        print(f"[*] AI analysis skipped (requires --report-dir to save output)")

    # Send scan complete notification
    if notifier:
        # Get program name from file path or URL
        program_name = "Unknown"
        if args.file:
            program_name = os.path.basename(args.file).replace('.txt', '').replace('_', ' ').title()
        elif args.url:
            try:
                program_name = urlparse(args.url).netloc
            except Exception:
                pass

        notifier.notify_scan_complete(
            program_name=program_name,
            total_targets=len(results),
            vulnerable=len(vulnerable),
            rce_confirmed=len(rce_confirmed),
            duration_seconds=duration
        )
        notify_stats = notifier.get_stats()
        print(f"[+] Notifications sent: {notify_stats['sent']}")
        if notify_stats['failed'] > 0:
            print(f"[!] Notifications failed: {notify_stats['failed']}")

    # Cleanup
    if temp_file:
        try:
            os.unlink(temp_file.name)
        except Exception:
            pass
    
    scanner.close()
    if log_writer:
        log_writer.close()


if __name__ == '__main__':
    main()

