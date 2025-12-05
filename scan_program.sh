#!/bin/bash
#
# scan_program.sh - Full Attack Surface Scanner with Proxy Support
# Subdomain enumeration + live host detection + React2Shell scanning
#
# Version: v2.8
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Print usage
usage() {
    echo "Usage: $0 -n PROGRAM_NAME -d DOMAINS_FILE -p PROXY_URL [OPTIONS]"
    echo ""
    echo "Required:"
    echo "  -n, --name NAME        Program/company name (e.g., 'mycompany')"
    echo "  -d, --domains FILE     Root domains file (one domain per line)"
    echo "  -p, --proxy URL        Rotating proxy URL (required)"
    echo "                         Example: http://user:pass@p.webshare.io:80"
    echo ""
    echo "Options:"
    echo "  -t, --threads NUM      Number of threads (default: 10)"
    echo "  -o, --output DIR       Output directory (default: current directory)"
    echo "  -h, --help             Show this help message"
    echo ""
    echo "Example:"
    echo "  $0 -n mycompany -d domains.txt -p \"http://user:pass@p.webshare.io:80\""
    exit 1
}

# Default values
THREADS=10
OUTPUT_DIR="."

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -n|--name)
            PROGRAM_NAME="$2"
            shift 2
            ;;
        -d|--domains)
            ROOT_DOMAINS="$2"
            shift 2
            ;;
        -p|--proxy)
            PROXY_URL="$2"
            shift 2
            ;;
        -t|--threads)
            THREADS="$2"
            shift 2
            ;;
        -o|--output)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo -e "${RED}Error: Unknown option $1${NC}"
            usage
            ;;
    esac
done

# Validate required arguments
if [[ -z "$PROGRAM_NAME" ]]; then
    echo -e "${RED}Error: Program name is required (-n)${NC}"
    usage
fi

if [[ -z "$ROOT_DOMAINS" ]]; then
    echo -e "${RED}Error: Domains file is required (-d)${NC}"
    usage
fi

if [[ -z "$PROXY_URL" ]]; then
    echo -e "${RED}Error: Proxy URL is required (-p)${NC}"
    usage
fi

if [[ ! -f "$ROOT_DOMAINS" ]]; then
    echo -e "${RED}Error: Domains file not found: $ROOT_DOMAINS${NC}"
    exit 1
fi

# Create output directory if needed
mkdir -p "$OUTPUT_DIR"

# File paths
SUBS_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_subs.txt"
LIVE_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_live.txt"
RESULTS_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_results.json"
REPORTS_DIR="${OUTPUT_DIR}/${PROGRAM_NAME}_reports"

echo -e "${GREEN}=========================================="
echo "  Attack Surface Scanner v2.8"
echo "==========================================${NC}"
echo ""
echo -e "Program:  ${YELLOW}$PROGRAM_NAME${NC}"
echo -e "Domains:  ${YELLOW}$ROOT_DOMAINS${NC}"
echo -e "Proxy:    ${YELLOW}[CONFIGURED]${NC}"
echo -e "Threads:  ${YELLOW}$THREADS${NC}"
echo ""

# Step 1: Subdomain enumeration (with proxy)
echo -e "${YELLOW}[*] Step 1: Finding subdomains (via proxy)...${NC}"
subfinder -dL "$ROOT_DOMAINS" -proxy "$PROXY_URL" -o "$SUBS_FILE" -silent

if [[ -f "$SUBS_FILE" ]]; then
    SUBDOMAIN_COUNT=$(wc -l < "$SUBS_FILE")
    echo -e "${GREEN}[+] Found $SUBDOMAIN_COUNT subdomains${NC}"
else
    echo -e "${RED}[!] No subdomains found${NC}"
    exit 1
fi

# Step 2: Check alive hosts (with proxy)
echo -e "${YELLOW}[*] Step 2: Checking live targets (via proxy)...${NC}"
cat "$SUBS_FILE" | httpx -proxy "$PROXY_URL" -silent -threads "$THREADS" -o "$LIVE_FILE"

if [[ -f "$LIVE_FILE" ]]; then
    LIVE_COUNT=$(wc -l < "$LIVE_FILE")
    echo -e "${GREEN}[+] Found $LIVE_COUNT live targets${NC}"
else
    echo -e "${RED}[!] No live targets found${NC}"
    exit 1
fi

# Step 3: Scan for React2Shell (with proxy)
echo -e "${YELLOW}[*] Step 3: Scanning for React2Shell (CVE-2025-55182)...${NC}"
python3 react_scanner_proxy.py \
    -f "$LIVE_FILE" \
    --proxy "$PROXY_URL" \
    -v \
    -o "$RESULTS_FILE" \
    -t "$THREADS" \
    --delay 1.0

# Step 4: Generate reports
echo -e "${YELLOW}[*] Step 4: Generating reports...${NC}"
python3 analyze_results.py \
    -i "$RESULTS_FILE" \
    -o "$REPORTS_DIR" \
    --confidence medium

echo ""
echo -e "${GREEN}=========================================="
echo "  SCAN COMPLETE"
echo "==========================================${NC}"
echo ""
echo "  Subdomains found: $SUBDOMAIN_COUNT"
echo "  Live targets:     $LIVE_COUNT"
echo ""
echo "  Output files:"
echo "    - Subdomains: $SUBS_FILE"
echo "    - Live hosts: $LIVE_FILE"
echo "    - Results:    $RESULTS_FILE"
echo "    - Reports:    $REPORTS_DIR/"
echo ""
