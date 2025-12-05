# 1. Install dependencies
pip3 install requests

# 2. Setup rotating proxy (RECOMMENDED - easier)
# Get credentials from Webshare.io dashboard > Proxy List
python3 setup_webshare_proxies.py --rotating --username "ionsecurity-US-rotate" --password "K5w2IS4xGGCn"

# Alternative: Download proxy list (if you prefer)
# python3 setup_webshare_proxies.py --api-key YOUR_API_KEY

# 3. Create targets list
nano targets.txt
# Add your targets, one per line

# 4. Run main scanner with rotating proxy (EASIEST)
python3 react_scanner_proxy.py -f targets.txt --proxy-url "http://ionsecurity-US-rotate:K5w2IS4xGGCn@p.webshare.io:80" -v -o results.json

# Alternative: Use proxy list file
# python3 react_scanner_proxy.py -f targets.txt --proxy-file proxies.txt -v -o results.json

# 5. Generate reports
python3 analyze_results.py -i results.json -o reports/ --confidence high

# 6. Safe PoC validation (for specific target)
python3 safe_poc_validator.py -u https://vulnerable-target.com --proxy "http://ionsecurity-US-rotate:K5w2IS4xGGCn@p.webshare.io:80" -o evidence.json

# 7. Quick check with rotating proxy
python3 quick_check_proxy.py -f targets.txt --proxy-url "http://ionsecurity-US-rotate:K5w2IS4xGGCn@p.webshare.io:80"

# 8. Submit reports to bug bounty programs!