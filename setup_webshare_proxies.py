#!/usr/bin/env python3
"""
Helper script to download and format Webshare.io proxies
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

def main():
    parser = argparse.ArgumentParser(
        description='Download Webshare.io proxy list',
        epilog="""
Get your API key from: https://proxy.webshare.io/userapi/

Example:
  python3 setup_webshare_proxies.py --api-key YOUR_API_KEY
        """
    )
    
    parser.add_argument('--api-key', required=True,
                       help='Your Webshare.io API key')
    parser.add_argument('-o', '--output', default='proxies.txt',
                       help='Output file (default: proxies.txt)')
    
    args = parser.parse_args()
    
    download_webshare_proxies(args.api_key, args.output)

if __name__ == '__main__':
    main()