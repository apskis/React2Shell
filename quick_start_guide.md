# Quick Start Guide - React2Shell Scanner Suite

# 1. Install dependencies
pip3 install -r requirements.txt

# 2. Setup rotating proxy (RECOMMENDED - easier)
# Get credentials from Webshare.io dashboard > Proxy List > Rotating Residential
python3 setup_webshare_proxies.py --rotating --username "ionsecurity-US-rotate" --password "K5w2IS4xGGCn"

# This creates proxy_config.txt with your proxy URL ready to use
# Alternative: Download proxy list (if you prefer individual proxies)
# python3 setup_webshare_proxies.py --api-key YOUR_API_KEY

# 3. Create targets list
nano targets.txt
# Add your targets, one per line:
# https://example.com
# https://target2.com

# 4. Run main scanner with rotating proxy (EASIEST METHOD)
python3 react_scanner_proxy.py -f targets.txt --proxy-url "http://ionsecurity-US-rotate:K5w2IS4xGGCn@p.webshare.io:80" -v -o results.json

# Alternative: Use proxy list file (if you downloaded individual proxies)
# python3 react_scanner_proxy.py -f targets.txt --proxy-file proxies.txt -v -o results.json

# 5. Generate bug bounty reports
python3 analyze_results.py -i results.json -o reports/ --confidence high

# 6. Safe PoC validation (for specific target - detailed validation)
python3 safe_poc_validator.py -u https://vulnerable-target.com --proxy "http://ionsecurity-US-rotate:K5w2IS4xGGCn@p.webshare.io:80" -o evidence.json

# 7. Quick check with rotating proxy (fast triage)
python3 quick_check_proxy.py -f targets.txt --proxy-url "http://ionsecurity-US-rotate:K5w2IS4xGGCn@p.webshare.io:80"

# Alternative: Quick check with proxy list
# python3 quick_check_proxy.py -f targets.txt --proxy-file proxies.txt

# 8. Review generated reports in reports/ directory
# 9. Submit reports to bug bounty programs!

# TIPS:
# - Rotating proxy endpoint automatically rotates IPs - no management needed
# - Use --proxy-url for easiest setup (recommended)
# - Use --proxy-file if you prefer managing individual proxy lists
# - Add -v flag for verbose output to see detailed scanning progress
# - Use --confidence high in analyze_results.py to filter only high-confidence findings