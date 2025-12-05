#!/bin/bash
#
# fast_scan.sh - React2Shell Scanner Wrapper
# Simplifies running the scanner suite with common options
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Default values
TARGETS_FILE="targets.txt"
OUTPUT_DIR="results"
THREADS=10
MODE="quick"  # quick or full

# Print banner
print_banner() {
    echo -e "${GREEN}"
    echo "=========================================="
    echo "  React2Shell Scanner Suite v1.2.0"
    echo "=========================================="
    echo -e "${NC}"
}

# Print usage
usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  -f, --file FILE        Targets file (default: targets.txt)"
    echo "  -p, --proxy URL        Rotating proxy URL (required)"
    echo "                         Example: http://user:pass@p.webshare.io:80"
    echo "  -m, --mode MODE        Scan mode: quick or full (default: quick)"
    echo "  -t, --threads NUM      Number of threads (default: 10)"
    echo "  -o, --output DIR       Output directory (default: results)"
    echo "  -h, --help             Show this help message"
    echo ""
    echo "Examples:"
    echo "  # Quick scan (fast triage)"
    echo "  $0 -f targets.txt -p \"http://user:pass@p.webshare.io:80\""
    echo ""
    echo "  # Full scan with reports"
    echo "  $0 -f targets.txt -p \"http://user:pass@p.webshare.io:80\" -m full"
    echo ""
    echo "Workflow:"
    echo "  1. quick  -> fast_check_proxy.py (fast triage)"
    echo "  2. full   -> react_scanner_proxy.py + analyze_results.py"
    exit 1
}

# Parse arguments
PROXY_URL=""

while [[ $# -gt 0 ]]; do
    case $1 in
        -f|--file)
            TARGETS_FILE="$2"
            shift 2
            ;;
        -p|--proxy)
            PROXY_URL="$2"
            shift 2
            ;;
        -m|--mode)
            MODE="$2"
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
if [[ -z "$PROXY_URL" ]]; then
    echo -e "${RED}Error: Proxy URL is required (-p)${NC}"
    echo ""
    usage
fi

if [[ ! -f "$TARGETS_FILE" ]]; then
    echo -e "${RED}Error: Targets file not found: $TARGETS_FILE${NC}"
    exit 1
fi

# Check Python dependencies
check_deps() {
    echo -e "${YELLOW}[*] Checking dependencies...${NC}"
    if ! python3 -c "import requests" 2>/dev/null; then
        echo -e "${RED}[!] Missing 'requests' module. Installing...${NC}"
        pip3 install -r requirements.txt
    fi
    echo -e "${GREEN}[+] Dependencies OK${NC}"
}

# Run quick scan
run_quick_scan() {
    echo -e "${YELLOW}[*] Running quick scan...${NC}"
    echo ""

    python3 quick_check_proxy.py \
        -f "$TARGETS_FILE" \
        --proxy-url "$PROXY_URL" \
        -t "$THREADS"

    echo ""
    echo -e "${GREEN}[+] Quick scan complete${NC}"
}

# Run full scan
run_full_scan() {
    mkdir -p "$OUTPUT_DIR"

    TIMESTAMP=$(date +%Y%m%d_%H%M%S)
    RESULTS_FILE="${OUTPUT_DIR}/scan_${TIMESTAMP}.json"
    REPORTS_DIR="${OUTPUT_DIR}/reports_${TIMESTAMP}"

    echo -e "${YELLOW}[*] Running full scan...${NC}"
    echo -e "    Output: $RESULTS_FILE"
    echo ""

    # Run main scanner
    python3 react_scanner_proxy.py \
        -f "$TARGETS_FILE" \
        --proxy-url "$PROXY_URL" \
        -t "$THREADS" \
        -v \
        -o "$RESULTS_FILE"

    echo ""
    echo -e "${YELLOW}[*] Generating reports...${NC}"

    # Generate reports
    python3 analyze_results.py \
        -i "$RESULTS_FILE" \
        -o "$REPORTS_DIR" \
        --confidence medium

    echo ""
    echo -e "${GREEN}=========================================="
    echo "  SCAN COMPLETE"
    echo "==========================================${NC}"
    echo ""
    echo "Results: $RESULTS_FILE"
    echo "Reports: $REPORTS_DIR/"
    echo ""
}

# Main
print_banner
check_deps

TARGET_COUNT=$(grep -cv '^#\|^$' "$TARGETS_FILE" 2>/dev/null || echo "0")
echo -e "Targets: ${YELLOW}$TARGET_COUNT${NC} from $TARGETS_FILE"
echo -e "Mode:    ${YELLOW}$MODE${NC}"
echo -e "Threads: ${YELLOW}$THREADS${NC}"
echo ""

case $MODE in
    quick)
        run_quick_scan
        ;;
    full)
        run_full_scan
        ;;
    *)
        echo -e "${RED}Error: Invalid mode '$MODE'. Use 'quick' or 'full'${NC}"
        exit 1
        ;;
esac
