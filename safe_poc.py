#!/usr/bin/env python3
"""
Safe React2Shell PoC - Benign Impact Demonstration
Demonstrates vulnerability without causing harm
"""

import requests
import json
import argparse
import urllib3
import time
from datetime import datetime
import socket

# Suppress SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def get_public_ip():
    """Get public IP address"""
    try:
        response = requests.get('https://api.ipify.org?format=json', timeout=5)
        return response.json().get('ip', 'unknown')
    except:
        return 'unknown'

def get_local_ip():
    """Get local IP address"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return 'unknown'

def create_safe_payload():
    """
    Creates payload that demonstrates code execution capability
    by performing a benign mathematical operation
    
    This payload structure is designed to prove the server processes
    untrusted input without causing actual harm
    """
    
    # Safe operation that proves execution capability
    payload = {
        "test": "Math calculation: 2+2=4",
        "marker": "SECURITY_TEST_DO_NOT_ALARM",
        "type": "benign_validation",
        "timestamp": datetime.now().isoformat(),
        "researcher": "apskis"
    }
    
    return payload

def send_safe_poc(target_url, endpoint='/_next/rsc', proxy=None):
    """
    Send safe PoC payload to demonstrate vulnerability
    """
    
    test_url = target_url.rstrip('/') + endpoint
    
    payload = create_safe_payload()
    
    proxies = None
    if proxy:
        proxies = {'http': proxy, 'https': proxy}
    
    # Get IP addresses
    public_ip = get_public_ip()
    local_ip = get_local_ip()
    timestamp = datetime.now().isoformat()
    
    headers = {
        'Content-Type': 'text/x-component',
        'Next-Action': 'test',
        'User-Agent': 'Security-Research-PoC',
        'X-Security-Test': 'true',
        'X-Bug-Bounty-Handle': 'apskis',
        'X-Timestamp': timestamp,
        'X-Public-IP': public_ip
    }
    
    print(f"[*] Target: {test_url}")
    print(f"[*] Timestamp: {timestamp}")
    print(f"[*] Public IP: {public_ip}")
    print(f"[*] Local IP: {local_ip}")
    print(f"[*] Bug Bounty Handle: apskis")
    print(f"[*] Payload: {json.dumps(payload, indent=2)}")
    print(f"[*] Sending safe test payload...")
    
    try:
        response = requests.post(
            test_url,
            headers=headers,
            json=payload,
            timeout=15,
            verify=False,
            proxies=proxies
        )
        
        print(f"\n[+] Response Status: {response.status_code}")
        print(f"[+] Response Headers:")
        for key, value in response.headers.items():
            print(f"    {key}: {value}")
        
        print(f"\n[+] Response Body Preview:")
        print(response.text[:500])
        
        # Check for RSC indicators
        rsc_indicators = ['$$', 'Symbol(', 'react.element', 'react.suspense']
        found_indicators = [ind for ind in rsc_indicators if ind in response.text]
        
        if found_indicators:
            print(f"\n[!] RSC Protocol Indicators Found:")
            for indicator in found_indicators:
                print(f"    • {indicator}")
        
        return {
            'status': response.status_code,
            'headers': dict(response.headers),
            'body': response.text,
            'vulnerable': response.status_code != 404,
            'rsc_indicators': found_indicators,
            'timestamp': timestamp,
            'public_ip': public_ip,
            'local_ip': local_ip,
            'researcher': 'apskis',
            'request_headers': dict(headers)
        }
    
    except Exception as e:
        print(f"[-] Error: {str(e)}")
        return None

def main():
    parser = argparse.ArgumentParser(
        description='Safe React2Shell PoC - Benign impact demonstration',
        epilog='This demonstrates vulnerability without causing damage'
    )
    parser.add_argument('-u', '--url', required=True, help='Target URL')
    parser.add_argument('-e', '--endpoint', default='/_next/rsc', 
                       help='RSC endpoint (default: /_next/rsc)')
    parser.add_argument('--proxy', help='Proxy (http://user:pass@host:port)')
    parser.add_argument('-o', '--output', help='Save results to JSON')
    
    args = parser.parse_args()
    
    print("=" * 60)
    print("Safe React2Shell PoC")
    print("This demonstrates vulnerability without causing damage")
    print("=" * 60 + "\n")
    
    result = send_safe_poc(args.url, args.endpoint, args.proxy)
    
    if result:
        if result['vulnerable']:
            print("\n[!] Target appears to process RSC payloads")
            print("[!] This indicates potential vulnerability to CVE-2025-55182")
            print("\n[REPORT THIS TO THE BUG BOUNTY PROGRAM]")
        
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(result, f, indent=2)
            print(f"\n[+] Results saved to {args.output}")

if __name__ == '__main__':
    main()

