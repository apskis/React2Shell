#!/usr/bin/env python3
"""
Helper script to download and format Webshare.io proxies

Version: v2.15
"""

import requests
import argparse
from datetime import datetime

def download_webshare_proxies(api_key, output_file='proxies.txt'):
    """
    Download proxy list from Webshare.io API
    Get your API key from: https://proxy.webshare.io/userapi/
    """
    
    print(f"[*] Downloading proxies from Webshare.io...")
    
    url = "https://proxy.webshare.io/api/v2/proxy/list/"
    headers = {"Authorization": f"Token {api_key}"}
    
    try:
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        data = response.json()
        
        proxies = data.get('results', [])
        
        if not proxies:
            print("[!] No proxies found in account")
            return
        
        # Write to file in host:port:username:password format
        with open(output_file, 'w') as f:
            f.write("# Webshare.io Proxies\n")
            f.write(f"# Downloaded: {data.get('count', len(proxies))} proxies\n")
            f.write(f"# Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            for proxy in proxies:
                line = f"{proxy['proxy_address']}:{proxy['port']}:{proxy['username']}:{proxy['password']}\n"
                f.write(line)
        
        print(f"[+] Saved {len(proxies)} proxies to {output_file}")
        print(f"\nProxy Format: host:port:username:password")
        print(f"Example: {proxies[0]['proxy_address']}:{proxies[0]['port']}:user:pass")
        
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 401:
            print("[!] Invalid API key")
        else:
            print(f"[!] HTTP Error: {e}")
    except Exception as e:
        print(f"[!] Error: {str(e)}")

def save_rotating_proxy_config(domain, port, username, password, output_file='proxy_config.txt'):
    """Save rotating proxy endpoint configuration (easier option)"""
    proxy_url = f"http://{username}:{password}@{domain}:{port}"
    masked_url = f"http://****:****@{domain}:{port}"

    with open(output_file, 'w') as f:
        f.write("# Webshare.io Rotating Proxy Configuration\n")
        f.write(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("# This is a rotating endpoint - each request gets a random IP\n\n")
        f.write(f"# Proxy URL (use with --proxy-url flag):\n")
        f.write(f"{proxy_url}\n\n")
        f.write(f"# Individual components:\n")
        f.write(f"DOMAIN={domain}\n")
        f.write(f"PORT={port}\n")
        f.write(f"USERNAME={username}\n")
        f.write(f"PASSWORD={password}\n")

    print(f"[+] Rotating proxy config saved to {output_file}")
    print(f"\nProxy URL: {masked_url}")
    print(f"(Full credentials saved to {output_file})")
    print(f"\nUsage example:")
    print(f'  python3 react_scanner_proxy.py -f targets.txt --proxy-url "$(head -5 {output_file} | tail -1)"')

def main():
    parser = argparse.ArgumentParser(
        description='Download Webshare.io proxy list or configure rotating endpoint',
        epilog=""" 
Get your API key from: https://proxy.webshare.io/userapi/

For rotating proxy (RECOMMENDED - easier):
  python3 setup_webshare_proxies.py --rotating --domain p.webshare.io --port 80 --username USER --password PASS

For proxy list:
  python3 setup_webshare_proxies.py --api-key YOUR_API_KEY
        """
    )
    
    # Rotating proxy options
    parser.add_argument('--rotating', action='store_true',
                       help='Configure rotating proxy endpoint (easier option)')
    parser.add_argument('--domain', default='p.webshare.io',
                       help='Rotating proxy domain (default: p.webshare.io)')
    parser.add_argument('--port', type=int, default=80,
                       help='Rotating proxy port (default: 80)')
    parser.add_argument('--username', 
                       help='Rotating proxy username (from Webshare.io dashboard)')
    parser.add_argument('--password',
                       help='Rotating proxy password (from Webshare.io dashboard)')
    
    # Proxy list options
    parser.add_argument('--api-key',
                       help='Your Webshare.io API key (for proxy list download)')
    parser.add_argument('-o', '--output', default='proxies.txt',
                       help='Output file (default: proxies.txt)')
    
    args = parser.parse_args()
    
    if args.rotating:
        # Configure rotating proxy
        if not args.username or not args.password:
            print("[!] Error: --username and --password required for rotating proxy")
            print("[!] Get these from your Webshare.io dashboard > Proxy List")
            return
        
        save_rotating_proxy_config(
            args.domain, 
            args.port, 
            args.username, 
            args.password,
            output_file='proxy_config.txt'
        )
    elif args.api_key:
        # Download proxy list
        download_webshare_proxies(args.api_key, args.output)
    else:
        print("[!] Error: Either --rotating or --api-key is required")
        print("[!] Use --rotating for rotating endpoint (recommended)")
        print("[!] Use --api-key for proxy list download")

if __name__ == '__main__':
    main()