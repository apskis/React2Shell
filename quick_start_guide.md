# 1. Create all scripts
# Copy each script above into separate files

# 2. Install dependencies
pip3 install requests

# 3. Setup proxies
python3 setup_webshare_proxies.py --api-key YOUR_KEY

# 4. Create targets list
nano targets.txt
# Add your targets, one per line

# 5. Run main scanner
python3 react_scanner_proxy.py \
  -f targets.txt \
  --proxy-file proxies.txt \
  -v \
  -o results.json

# 6. Generate reports
python3 analyze_results.py \
  -i results.json \
  -o reports/ \
  --confidence high

# 7. Safe PoC validation (for specific target)
python3 safe_poc_validator.py \
  -u https://vulnerable-target.com \
  --proxy http://user:pass@proxy:port \
  -o evidence.json

# 8. Submit reports to bug bounty programs!