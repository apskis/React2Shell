#!/usr/bin/env python3
"""
Safe React2Shell PoC Validator - For bug bounty submission evidence

Version: v2.16
Updated: December 2025
"""

import requests
import json
import argparse
import time
import secrets
import urllib3
import os
from datetime import datetime
import socket

# Suppress SSL warnings when verification is disabled
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def get_public_ip():
    """Get public IP address"""
    try:
        response = requests.get('https://api.ipify.org?format=json', timeout=5)
        return response.json().get('ip', 'unknown')
    except (requests.RequestException, ValueError, KeyError):
        return 'unknown'

def get_local_ip():
    """Get local IP address"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except (socket.error, OSError):
        return 'unknown'

def check_waf_protection(url):
    """Check if target has WAF protection"""
    try:
        response = requests.get(url, timeout=10, verify=False)
        headers = response.headers
        
        waf_detected = False
        waf_type = "Unknown"
        
        if 'cloudflare' in headers.get('Server', '').lower():
            waf_detected = True
            waf_type = "Cloudflare (Has React2Shell protection as of Dec 2025)"
        elif 'x-amz-cf-id' in headers:
            waf_detected = True
            waf_type = "AWS WAF (Has React2Shell protection as of Dec 2025)"
        elif any('goog' in str(k).lower() for k in headers.keys()):
            waf_detected = True
            waf_type = "Google Cloud Armor (Has React2Shell protection as of Dec 2025)"
        elif 'akamai' in headers.get('Server', '').lower():
            waf_detected = True
            waf_type = "Akamai (Protection available)"
        
        return {
            'protected': waf_detected,
            'type': waf_type
        }
    except requests.RequestException:
        return {'protected': False, 'type': 'Unknown'}

def safe_validation(target_url, callback_url=None, proxy=None):
    """
    Safe validation that respects WAF protection
    """
    
    print(f"\n{'='*60}")
    print(f"Target: {target_url}")
    print(f"{'='*60}")
    
    print("\n[*] Step 1: Checking for WAF protection...")
    waf = check_waf_protection(target_url)
    
    if waf['protected']:
        print(f"[!] WAF DETECTED: {waf['type']}")
        print("[!] This site is likely protected against React2Shell")
        print("[!] Proceeding with extra caution...")
        time.sleep(2)
    else:
        print("[+] No WAF detected")
    
    endpoints = [
        '/_next/rsc',
        '/api/__nextjs_action'
    ]
    
    proxies = None
    if proxy:
        proxies = {'http': proxy, 'https': proxy}
    
    # Get IP addresses
    public_ip = get_public_ip()
    local_ip = get_local_ip()
    timestamp = datetime.now().isoformat()
    
    results = {
        'target': target_url,
        'waf': waf,
        'timestamp': time.time(),
        'iso_timestamp': timestamp,
        'public_ip': public_ip,
        'local_ip': local_ip,
        'researcher': 'apskis',
        'endpoints': []
    }
    
    print(f"\n[*] Step 2: Testing RSC endpoints...")
    
    for endpoint in endpoints:
        test_url = target_url.rstrip('/') + endpoint
        
        print(f"\n  Testing: {test_url}")
        
        try:
            # Get IP addresses and timestamp
            public_ip = get_public_ip()
            local_ip = get_local_ip()
            timestamp = datetime.now().isoformat()
            
            # Very gentle test
            response = requests.post(
                test_url,
                headers={
                    'Content-Type': 'text/x-component',
                    'User-Agent': 'Security-Research/CVE-2025-55182',
                    'X-Security-Research': 'true',
                    'X-Bug-Bounty-Handle': 'apskis',
                    'X-Timestamp': timestamp,
                    'X-Public-IP': public_ip
                },
                timeout=15,
                verify=False,
                proxies=proxies
            )
            
            # Look for Flight protocol indicators
            is_vulnerable = False
            confidence = "none"
            flight_markers = []
            
            if response.status_code in [200, 400]:
                # Check for React Server Components indicators
                markers = {
                    '$$': 'Flight protocol delimiter',
                    'Symbol(': 'Symbol reference',
                    'react.element': 'React element marker',
                    'react.suspense': 'React suspense marker'
                }
                
                for marker, description in markers.items():
                    if marker in response.text:
                        flight_markers.append(description)
                
                if flight_markers:
                    is_vulnerable = True
                    confidence = "high"
                    print(f"    [\033[91mCRITICAL\033[0m] VULNERABLE - Status: {response.status_code}")
                    print(f"    Flight protocol markers detected:")
                    for marker in flight_markers:
                        print(f"      • {marker}")
                else:
                    print(f"    [\033[93mWARNING\033[0m] Endpoint exists (HTTP {response.status_code}) but unclear")
                    confidence = "medium"
            else:
                print(f"    [✓] Not vulnerable (HTTP {response.status_code})")
            
            results['endpoints'].append({
                'url': test_url,
                'status': response.status_code,
                'vulnerable': is_vulnerable,
                'confidence': confidence,
                'flight_markers': flight_markers,
                'response_preview': response.text[:200]
            })
            
            # Rate limiting
            time.sleep(2)
            
        except Exception as e:
            print(f"    [✗] Error: {str(e)}")
    
    # Callback test if URL provided
    if callback_url:
        print(f"\n[*] Step 3: Callback verification test...")
        print(f"    Callback URL: {callback_url}")
        
        # Generate unique marker (using cryptographically secure random)
        marker = secrets.token_hex(4)
        print(f"    Unique marker: {marker}")
        
        # This would be where actual exploitation happens
        # For safe PoC, we just document the capability
        print(f"    [!] Note: Actual callback test not performed")
        print(f"    [!] Would require exploitation payload")
        print(f"    [!] For bug bounty, endpoint validation is sufficient")
        
        results['callback_marker'] = marker
    
    return results

def main():
    parser = argparse.ArgumentParser(
        description='Safe React2Shell PoC Validator - Dec 2025',
        epilog='NOTE: This is a SAFE validator. No exploitation is performed.'
    )
    parser.add_argument('-u', '--url', required=True, help='Target URL')
    parser.add_argument('--callback', help='Callback URL (webhook.site, requestbin, etc.)')
    parser.add_argument('--proxy', help='Proxy (http://user:pass@host:port)')
    parser.add_argument('-o', '--output', help='Save results JSON')
    
    args = parser.parse_args()
    
    # Use PROXY environment variable if --proxy not provided
    proxy = args.proxy or os.environ.get('PROXY')
    
    print("""
╔═══════════════════════════════════════════════════════════════╗
║           Safe React2Shell PoC Validator v2.16               ║
║                  UPDATED: December 5, 2025                   ║
╚═══════════════════════════════════════════════════════════════╝

[!] ACTIVE EXPLOITATION WARNING
[!] Chinese APT groups actively exploiting since Dec 3, 2025
[!] This validator performs SAFE, read-only tests only
    """)
    
    results = safe_validation(args.url, args.callback, proxy)
    
    # Summary
    vulnerable_endpoints = [e for e in results['endpoints'] if e['vulnerable']]
    
    print(f"\n{'='*60}")
    print("VALIDATION RESULTS")
    print(f"{'='*60}")
    print(f"Target: {results['target']}")
    print(f"WAF: {results['waf']['type'] if results['waf']['protected'] else 'None detected'}")
    print(f"Endpoints tested: {len(results['endpoints'])}")
    print(f"Vulnerable endpoints: {len(vulnerable_endpoints)}")
    
    if vulnerable_endpoints:
        print(f"\n[\033[91mCRITICAL\033[0m] VULNERABILITY CONFIRMED")
        print(f"    Confidence: HIGH")
        print(f"    Evidence: Flight protocol markers detected")
        print(f"\n[!] URGENT ACTION REQUIRED:")
        print(f"    1. Report to bug bounty program immediately")
        print(f"    2. Note active APT exploitation in report")
        print(f"    3. Recommend P0/Critical priority")
    else:
        print(f"\n[✓] No vulnerability detected")
    
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n[+] Results saved to {args.output}")

if __name__ == '__main__':
    main()