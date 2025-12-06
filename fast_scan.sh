#!/bin/bash
#
# fast_scan.sh - React2Shell Fast Scanner Wrapper
# Simplified interface for attack surface scanning
#
# Version: v2.16
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Use PROXY env variable if set
PROXY_URL="${PROXY:-}"

# Print banner
print_banner() {
    echo -e "${CYAN}"
    echo "╔═══════════════════════════════════════════════════════════════╗"
    echo "║        Fast React2Shell Scanner - Tech Detection Mode         ║"
    echo "╚═══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Print usage
usage() {
    echo "Usage: $0 DOMAINS_FILE OUTPUT_PREFIX [-p PROXY_URL] [OPTIONS]"
    echo ""
    echo "Arguments:"
    echo "  DOMAINS_FILE     Root domains file (one domain per line)"
    echo "  OUTPUT_PREFIX    Prefix for output files (e.g., 'google-ai')"
    echo ""
    echo "Options:"
    echo "  -p, --proxy URL  Rotating proxy URL (or set PROXY env var)"
    echo "  -t, --threads N  Number of threads (default: 50)"
    echo "  -o, --output DIR Output directory (default: results)"
    echo "  -d, --depth N    Subdomain scanning depth (default: 1, max: 5)"
    echo "                   1 = x.example.com, 2 = x.y.example.com, etc."
    echo "  -l, --log        Enable logging to file (saves all output)"
    echo "  --ca-cert FILE   Custom CA certificate for internal domains"
    echo "  -h, --help       Show this help message"
    echo ""
    echo "Proxy Setup (REQUIRED - choose one):"
    echo "  Option 1: Set environment variable (recommended)"
    echo "    export PROXY=\"http://username:password@p.webshare.io:80\""
    echo "    $0 domains.txt mycompany"
    echo ""
    echo "  Option 2: Pass as argument"
    echo "    $0 domains.txt mycompany -p \"http://user:pass@p.webshare.io:80\""
    echo ""
    echo "Examples:"
    echo "  # Scan Google assets (default depth: 1)"
    echo "  export PROXY=\"http://user:pass@p.webshare.io:80\""
    echo "  $0 google_domains.txt google-ai"
    echo ""
    echo "  # Scan with depth 2 (x.y.example.com)"
    echo "  $0 domains.txt scan-name -d 2"
    echo ""
    echo "  # Scan with depth 3 and custom output directory"
    echo "  $0 company_domains.txt company-scan -d 3 -o ./scans"
    echo ""
    echo "Pipeline:"
    echo "  [1/4] Subfinder     → Subdomain enumeration (via proxy)"
    echo "  [2/4] httpx         → Tech detection for React/Next.js (via proxy)"
    echo "  [3/4] Scanner       → CVE-2025-55182 detection (via proxy)"
    echo "  [4/4] Reports       → Bug bounty report generation"
    exit 1
}

# Default values
THREADS=50
OUTPUT_DIR="results"
DEPTH=1
ENABLE_LOG=false
CA_CERT=""

# Check for help first
if [[ "$1" == "-h" || "$1" == "--help" || -z "$1" ]]; then
    print_banner
    usage
fi

# Parse positional arguments
DOMAINS_FILE="$1"
OUTPUT_PREFIX="$2"
shift 2 2>/dev/null || true

# Parse optional arguments
while [[ $# -gt 0 ]]; do
    case $1 in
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
        -d|--depth)
            DEPTH="$2"
            # Validate depth (1-5)
            if ! [[ "$DEPTH" =~ ^[1-5]$ ]]; then
                echo -e "${RED}Error: Depth must be between 1 and 5${NC}"
                exit 1
            fi
            shift 2
            ;;
        -l|--log)
            ENABLE_LOG=true
            shift
            ;;
        --ca-cert)
            CA_CERT="$2"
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

# Validate arguments
if [[ -z "$DOMAINS_FILE" ]]; then
    echo -e "${RED}Error: Domains file is required${NC}"
    usage
fi

if [[ -z "$OUTPUT_PREFIX" ]]; then
    echo -e "${RED}Error: Output prefix is required${NC}"
    usage
fi

if [[ ! -f "$DOMAINS_FILE" ]]; then
    echo -e "${RED}Error: Domains file not found: $DOMAINS_FILE${NC}"
    exit 1
fi

if [[ -z "$PROXY_URL" ]]; then
    echo -e "${RED}Error: Proxy URL is required${NC}"
    echo ""
    echo -e "${YELLOW}Set the PROXY environment variable:${NC}"
    echo "  export PROXY=\"http://username:password@p.webshare.io:80\""
    echo ""
    echo -e "${YELLOW}Or pass it as an argument:${NC}"
    echo "  $0 $DOMAINS_FILE $OUTPUT_PREFIX -p \"http://user:pass@p.webshare.io:80\""
    exit 1
fi

# Export PROXY for child scripts
export PROXY="$PROXY_URL"

# Check dependencies
check_deps() {
    local missing=0

    if ! command -v subfinder &> /dev/null; then
        echo -e "${RED}[!] subfinder not found${NC}"
        echo "    Install: go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        missing=1
    fi

    if ! command -v httpx &> /dev/null; then
        echo -e "${RED}[!] httpx not found${NC}"
        echo "    Install: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
        missing=1
    fi

    if ! command -v jq &> /dev/null; then
        echo -e "${RED}[!] jq not found${NC}"
        echo "    Install: sudo apt install jq -y"
        missing=1
    fi

    if ! python3 -c "import requests" 2>/dev/null; then
        echo -e "${RED}[!] Python requests module not found${NC}"
        echo "    Install: pip3 install requests"
        missing=1
    fi

    if [[ $missing -eq 1 ]]; then
        echo ""
        echo -e "${RED}Please install missing dependencies and try again${NC}"
        exit 1
    fi
}

# Main execution
print_banner

echo -e "[*] Domains file: ${YELLOW}$DOMAINS_FILE${NC}"
echo -e "[*] Output prefix: ${YELLOW}$OUTPUT_PREFIX${NC}"
echo -e "${RED}[!] Active APT exploitation ongoing (Dec 2025)${NC}"
echo ""

# Check dependencies silently
check_deps

# Create output directory
mkdir -p "$OUTPUT_DIR"

# Build scan command with optional arguments
SCAN_CMD=(./scan_program.sh
    -n "$OUTPUT_PREFIX"
    -d "$DOMAINS_FILE"
    -p "$PROXY_URL"
    -t "$THREADS"
    -o "$OUTPUT_DIR"
    --depth "$DEPTH")

# Add logging if enabled
if [[ "$ENABLE_LOG" == "true" ]]; then
    SCAN_CMD+=(-l)
    echo -e "[*] Logging: ${GREEN}enabled${NC}"
fi

# Add CA cert if specified
if [[ -n "$CA_CERT" ]]; then
    SCAN_CMD+=(--ca-cert "$CA_CERT")
    echo -e "[*] CA Cert: ${CYAN}$CA_CERT${NC}"
fi

# Run the full scan pipeline
"${SCAN_CMD[@]}"
