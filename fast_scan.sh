#!/bin/bash

# Fast React2Shell Scanner with Tech Detection
# Usage: ./fast_scan.sh <domains_file> <output_name>

DOMAINS_FILE=$1
OUTPUT_NAME=${2:-scan}
PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"

if [ -z "$DOMAINS_FILE" ]; then
    echo "Usage: ./fast_scan.sh <domains_file> [output_name]"
    echo ""
    echo "Example:"
    echo "  ./fast_scan.sh google_domains.txt google-ai"
    echo ""
    echo "This will create:"
    echo "  - google-ai_subs.txt (all subdomains)"
    echo "  - google-ai_react.txt (React/Next.js sites only)"
    echo "  - google-ai_results.json (scan results)"
    echo "  - google-ai_reports/ (bug bounty reports)"
    exit 1
fi

echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║        Fast React2Shell Scanner - Tech Detection Mode       ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo ""
echo "[*] Domains file: $DOMAINS_FILE"
echo "[*] Output prefix: $OUTPUT_NAME"
echo "[!] Active APT exploitation ongoing (Dec 2025)"
echo ""

# Step 1: Find subdomains
echo "[1/4] Finding subdomains with Subfinder..."
subfinder -dL $DOMAINS_FILE -silent -o ${OUTPUT_NAME}_subs.txt
SUB_COUNT=$(wc -l < ${OUTPUT_NAME}_subs.txt 2>/dev/null || echo "0")
echo "      ✓ Found $SUB_COUNT subdomains"
echo ""

# Step 2: Filter for React/Next.js with httpx
echo "[2/4] Detecting React/Next.js sites with httpx..."
cat ${OUTPUT_NAME}_subs.txt | \
httpx -silent -threads 50 -tech-detect -json | \
jq -r 'select(.tech[]? | contains("Next.js") or contains("React")) | .url' \
> ${OUTPUT_NAME}_react.txt

REACT_COUNT=$(wc -l < ${OUTPUT_NAME}_react.txt 2>/dev/null || echo "0")
echo "      ✓ Found $REACT_COUNT React/Next.js sites"
echo ""

# Step 3: Scan for React2Shell vulnerability
echo "[3/4] Scanning for CVE-2025-55182 (React2Shell)..."
if [ "$REACT_COUNT" -eq "0" ]; then
    echo "      ⚠ No React/Next.js sites found, skipping scan"
else
    cat ${OUTPUT_NAME}_react.txt | \
    python3 react_scanner_proxy.py \
        -f - \
        --proxy $PROXY \
        -v \
        -o ${OUTPUT_NAME}_results.json \
        -t 5 \
        --delay 1.0
fi
echo ""

# Step 4: Generate reports
if [ -f "${OUTPUT_NAME}_results.json" ]; then
    echo "[4/4] Generating bug bounty reports..."
    python3 analyze_results.py \
        -i ${OUTPUT_NAME}_results.json \
        -o ${OUTPUT_NAME}_reports/ \
        --confidence high
    
    REPORT_COUNT=$(ls ${OUTPUT_NAME}_reports/*.md 2>/dev/null | wc -l)
    echo "      ✓ Generated $REPORT_COUNT reports"
else
    echo "[4/4] No results to generate reports from"
fi

echo ""
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║                     SCAN COMPLETE                            ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo ""
echo "Summary:"
echo "  • Total subdomains:     $SUB_COUNT"
echo "  • React/Next.js sites:  $REACT_COUNT"
if [ -f "${OUTPUT_NAME}_results.json" ]; then
    VULN_COUNT=$(grep -c '"vulnerable": true' ${OUTPUT_NAME}_results.json 2>/dev/null || echo "0")
    echo "  • Vulnerable sites:     $VULN_COUNT"
fi
echo ""
echo "Output files:"
echo "  • ${OUTPUT_NAME}_subs.txt      - All discovered subdomains"
echo "  • ${OUTPUT_NAME}_react.txt     - React/Next.js sites only"
echo "  • ${OUTPUT_NAME}_results.json  - Scan results"
echo "  • ${OUTPUT_NAME}_reports/      - Bug bounty reports (if any)"
echo ""