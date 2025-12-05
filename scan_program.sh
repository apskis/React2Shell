#!/bin/bash
# save as: scan_program.sh

PROGRAM_NAME=$1  # e.g., "google-ai-vrp"
ROOT_DOMAINS=$2  # e.g., "domains.txt"

echo "[*] Starting scan for: $PROGRAM_NAME"

# Step 1: Subdomain enumeration
echo "[*] Finding subdomains..."
subfinder -dL $ROOT_DOMAINS -o ${PROGRAM_NAME}_subs.txt -silent
SUBDOMAIN_COUNT=$(wc -l < ${PROGRAM_NAME}_subs.txt)
echo "[+] Found $SUBDOMAIN_COUNT subdomains"

# Step 2: Check alive
echo "[*] Checking live targets..."
cat ${PROGRAM_NAME}_subs.txt | httpx -silent -threads 50 -o ${PROGRAM_NAME}_live.txt
LIVE_COUNT=$(wc -l < ${PROGRAM_NAME}_live.txt)
echo "[+] Found $LIVE_COUNT live targets"

# Step 3: Scan for React2Shell
echo "[*] Scanning for React2Shell (CVE-2025-55182)..."
python3 react_scanner_proxy.py \
  -f ${PROGRAM_NAME}_live.txt \
  --proxy-file proxies.txt \
  -v \
  -o ${PROGRAM_NAME}_results.json \
  -t 5 \
  --delay 1.0

# Step 4: Generate reports
echo "[*] Generating reports..."
python3 analyze_results.py \
  -i ${PROGRAM_NAME}_results.json \
  -o ${PROGRAM_NAME}_reports/ \
  --confidence high

echo "[✓] Scan complete!"
echo "    Subdomains: $SUBDOMAIN_COUNT"
echo "    Live: $LIVE_COUNT"
echo "    Results: ${PROGRAM_NAME}_results.json"
echo "    Reports: ${PROGRAM_NAME}_reports/"