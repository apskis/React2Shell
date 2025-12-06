#!/usr/bin/env python3
"""
Quick React2Shell checker with proxy support
Fast triage for large target lists

Version: v2.10
Updated: December 2025
"""

import requests
import re
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin
import random
import time
import urllib3

# Suppress only InsecureRequestWarning when needed
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Firefox/121.0',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0'
]

def load_proxies(proxy_file):
    """Load proxies from Webshare.io format file"""
    proxies = []
    with open(proxy_file, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            # Parse Webshare format: host:port:username:password
            if line.count(':') == 3:
                host, port, username, password = line.split(':')
                proxy_url = f"http://{username}:{password}@{host}:{port}"
                proxies.append(proxy_url)
            elif '@' in line:
                # Already in username:password@host:port format
                proxy_url = f"http://{line}"
                proxies.append(proxy_url)
            else:
                proxies.append(line)
    
    return proxies

def get_proxy(proxy_url=None, proxy_list=None):
    """Get proxy - either single rotating endpoint or random from list"""
    # Use rotating endpoint if provided (easier - recommended)
    if proxy_url:
        return {
            'http': proxy_url,
            'https': proxy_url
        }
    
    # Otherwise use proxy list
    if not proxy_list:
        return None
    
    proxy = random.choice(proxy_list)
    return {
        'http': proxy,
        'https': proxy
    }

def check_waf(url, proxies, headers):
    """Quick WAF detection"""
    try:
        response = requests.get(url, timeout=5, verify=False, headers=headers, proxies=proxies)
        h = response.headers

        if 'cloudflare' in h.get('Server', '').lower():
            return 'Cloudflare'
        elif 'x-amz-cf-id' in h:
            return 'AWS'
        elif any('goog' in str(k).lower() for k in h.keys()):
            return 'Google'

        return None
    except requests.RequestException:
        return None

def check_single_target(url, proxy_url=None, proxy_list=None, timeout=8):
    """Quick check for React version with proxy - UPDATED"""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    proxies = get_proxy(proxy_url=proxy_url, proxy_list=proxy_list)
    headers = {'User-Agent': random.choice(USER_AGENTS)}
    
    try:
        # Quick WAF check
        waf = check_waf(url, proxies, headers)
        waf_note = f" [WAF: {waf}]" if waf else ""
        
        # Check main page
        response = requests.get(
            url, 
            timeout=timeout, 
            verify=False,
            headers=headers,
            proxies=proxies
        )
        
        # Quick header check
        if 'Next.js' in response.headers.get('X-Powered-By', ''):
            print(f"[+] {url} - Next.js detected{waf_note}")
        
        # Find first few JS files
        js_files = re.findall(r'src=["\']([^"\']*\.js)', response.text)[:5]
        
        for js_path in js_files:
            js_url = urljoin(url, js_path)
            
            # Get proxy for each request (rotating endpoint handles rotation automatically)
            proxies = get_proxy(proxy_url=proxy_url, proxy_list=proxy_list)
            headers = {'User-Agent': random.choice(USER_AGENTS)}
            
            try:
                js_resp = requests.get(
                    js_url, 
                    timeout=5, 
                    verify=False,
                    headers=headers,
                    proxies=proxies
                )
                
                # UPDATED: Check for React 19.0-19.2.0 specifically
                if re.search(r'react-server-dom.*19\.[0-2]\.0', js_resp.text):
                    return f"[\033[91mCRITICAL\033[0m] VULNERABLE: {url}{waf_note} - React 19.x RSC detected"
                
                # Check for React 19 with RSC
                if 'react-server-dom' in js_resp.text and re.search(r'"19\.[0-2]\.', js_resp.text):
                    return f"[\033[93mWARNING\033[0m] SUSPICIOUS: {url}{waf_note} - React 19 + RSC"
                
                # Check for Flight protocol markers
                if any(marker in js_resp.text for marker in ['$$', 'Symbol(react']):
                    return f"[?] SUSPICIOUS: {url}{waf_note} - Flight protocol found"

            except requests.RequestException:
                continue
        
        return f"✓ {url}{waf_note} - No obvious vulnerabilities"
        
    except Exception as e:
        return f"✗ {url} - Error: {str(e)[:50]}"

def main():
    parser = argparse.ArgumentParser(
        description='Quick React2Shell checker - UPDATED Dec 5, 2025'
    )
    parser.add_argument('-f', '--file', required=True, help='Target file')
    parser.add_argument('--proxy-url', help='Single rotating proxy endpoint (e.g., http://user:pass@p.webshare.io:80) - RECOMMENDED')
    parser.add_argument('--proxy-file', help='Proxy file (Webshare format) - alternative to --proxy-url')
    parser.add_argument('-t', '--threads', type=int, default=10, help='Threads (default: 10)')
    args = parser.parse_args()
    
    # Validate proxy arguments
    if not args.proxy_url and not args.proxy_file:
        print("[!] Error: Either --proxy-url or --proxy-file is required")
        return
    
    proxy_url = None
    proxy_list = None
    
    if args.proxy_url:
        # Use rotating proxy endpoint (easier - recommended)
        proxy_url = args.proxy_url
        print(f"[+] Using rotating proxy endpoint")
    else:
        # Load proxies from file
        print("[*] Loading proxies from file...")
        proxy_list = load_proxies(args.proxy_file)
        print(f"[+] Loaded {len(proxy_list)} proxies")
    
    # Load targets
    with open(args.file) as f:
        targets = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    
    print(f"[*] Checking {len(targets)} targets...")
    print(f"[!] ALERT: Active exploitation by APT groups (Dec 2025)\n")
    
    # Scan with threading
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(check_single_target, url, proxy_url, proxy_list): url for url in targets}
        
        for future in as_completed(futures):
            result = future.result()
            print(result)

if __name__ == '__main__':
    main()