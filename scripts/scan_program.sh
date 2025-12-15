#!/bin/bash
#
# scan_program.sh - Full Attack Surface Scanner with Proxy Support
# Subdomain enumeration + Tech detection + React filtering + React2Shell scanning + CVE Correlation
#
# Version: v2.34.0 - Notifications, resume, prioritization, custom rules
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Use environment variables if set
PROXY_URL="${PROXY:-}"
CALLBACK_URL_ENV="${CALLBACK_URL:-}"
NVD_API_KEY_ENV="${NVD_API_KEY:-}"
ANTHROPIC_API_KEY_ENV="${ANTHROPIC_API_KEY:-}"

# Print usage
usage() {
    echo "Usage: $0 -n PROGRAM_NAME -d DOMAINS_FILE [-p PROXY_URL] [OPTIONS]"
    echo ""
    echo "Required:"
    echo "  -n, --name NAME        Program/company name (e.g., 'google-ai')"
    echo "  -d, --domains FILE     Root domains file (one domain per line)"
    echo ""
    echo "Proxy (one required):"
    echo "  -p, --proxy URL        Rotating proxy URL"
    echo "  OR set PROXY env var:  export PROXY=\"http://user:pass@p.webshare.io:80\""
    echo ""
    echo "Output Structure:"
    echo "  Each scan creates a dedicated folder: {PROGRAM_NAME}-scan/"
    echo "  All output files are stored inside this folder."
    echo "  This allows organizing multiple bug bounty programs in one repo."
    echo ""
    echo "Cache/Resume Options (skip discovery stages):"
    echo "  --use-subs [FILE]      Skip subfinder, use cached subdomains file"
    echo "                         (Auto-detects from scan folder if FILE omitted)"
    echo "  --use-react [FILE]     Skip subfinder+httpx, use cached React endpoints"
    echo "                         (Auto-detects from scan folder if FILE omitted)"
    echo ""
    echo "  TIP: Use -o to specify which program's folder to use for rescans"
    echo ""
    echo "Options:"
    echo "  -t, --threads NUM      Number of threads (default: 50)"
    echo "  -o, --output DIR       Output directory (default: {PROGRAM_NAME}-scan)"
    echo "  --depth N              Subdomain scanning depth (default: 1, max: 5)"
    echo "                         1 = x.example.com, 2 = x.y.example.com, etc."
    echo "  -l, --log              Enable logging to file (auto-named based on scan)"
    echo "  --ca-cert FILE         Custom CA certificate for internal domains"
    echo "  --correlate-cves       Enable CVE correlation with NVD database"
    echo "  --no-correlate         Disable CVE correlation"
    echo ""
    echo "v2.26.0 Enhanced Fingerprinting Options (enabled by default):"
    echo "  --callback URL         Callback URL for RCE verification (or set CALLBACK_URL env)"
    echo "  --safe-mode            Disable active RCE testing (indicator-only scan)"
    echo "  --no-payload-test      Disable RCE payload testing"
    echo "  --no-waf-bypass        Disable WAF bypass attempts"
    echo "  -h, --help             Show this help message"
    echo ""
    echo "Examples:"
    echo "  # Full scan - creates google-ai-scan/ folder with all results"
    echo "  export PROXY=\"http://user:pass@p.webshare.io:80\""
    echo "  $0 -n google-ai -d google_domains.txt"
    echo ""
    echo "  # Re-scan using cached React endpoints (auto-detects file in scan folder)"
    echo "  $0 -n google-ai --use-react -o google-ai-scan"
    echo ""
    echo "  # Re-scan with explicit file path"
    echo "  $0 -n google-ai --use-react google-ai-scan/google-ai_react.txt -o google-ai-scan"
    echo ""
    echo "  # Re-scan using cached subdomains"
    echo "  $0 -n google-ai --use-subs -o google-ai-scan"
    exit 1
}

# Default values
THREADS=50
OUTPUT_DIR=""  # Will be set to {PROGRAM_NAME}-scan if not specified
DEPTH=1
ENABLE_LOG=false
CA_CERT=""
CORRELATE_CVES=false
USE_CACHED_SUBS=""
# v2.25.0 Aggressive mode options
CALLBACK_URL="${CALLBACK_URL_ENV}"
SAFE_MODE=false
NO_PAYLOAD_TEST=false
NO_WAF_BYPASS=false
USE_CACHED_REACT=""
QUIET_MODE=false
# v2.31.0 AI Scan Modes
SCAN_MODE="fast"
# v2.33.0 Notifications
NOTIFY_WEBHOOK="${NOTIFY_WEBHOOK:-}"
# v2.34.0 Resume
RESUME_SCAN=false
NO_RESUME=false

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
        --depth)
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
        --correlate-cves)
            CORRELATE_CVES=true
            shift
            ;;
        --no-correlate)
            CORRELATE_CVES=false
            shift
            ;;
        --use-subs)
            # File path is optional - will auto-detect from -o folder if not provided
            if [[ -n "$2" && "$2" != -* ]]; then
                USE_CACHED_SUBS="$2"
                shift 2
            else
                USE_CACHED_SUBS="AUTO"
                shift
            fi
            ;;
        --use-react)
            # File path is optional - will auto-detect from -o folder if not provided
            if [[ -n "$2" && "$2" != -* ]]; then
                USE_CACHED_REACT="$2"
                shift 2
            else
                USE_CACHED_REACT="AUTO"
                shift
            fi
            ;;
        # v2.25.0 Aggressive mode options
        --callback)
            CALLBACK_URL="$2"
            shift 2
            ;;
        --safe-mode)
            SAFE_MODE=true
            shift
            ;;
        --no-payload-test)
            NO_PAYLOAD_TEST=true
            shift
            ;;
        --no-waf-bypass)
            NO_WAF_BYPASS=true
            shift
            ;;
        --quiet|--no-banner)
            QUIET_MODE=true
            shift
            ;;
        --fast)
            SCAN_MODE="fast"
            shift
            ;;
        --smart)
            SCAN_MODE="smart"
            shift
            ;;
        --thorough)
            SCAN_MODE="thorough"
            shift
            ;;
        --notify)
            NOTIFY_WEBHOOK="$2"
            shift 2
            ;;
        --resume)
            RESUME_SCAN=true
            shift
            ;;
        --no-resume)
            NO_RESUME=true
            shift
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

# Set default output directory to {PROGRAM_NAME}-scan if not specified
if [[ -z "$OUTPUT_DIR" ]]; then
    OUTPUT_DIR="${PROGRAM_NAME}-scan"
fi

# Auto-construct cache file paths if set to "AUTO" (using output folder)
if [[ "$USE_CACHED_REACT" == "AUTO" ]]; then
    USE_CACHED_REACT="${OUTPUT_DIR}/${PROGRAM_NAME}_react.txt"
fi
if [[ "$USE_CACHED_SUBS" == "AUTO" ]]; then
    USE_CACHED_SUBS="${OUTPUT_DIR}/${PROGRAM_NAME}_subs.txt"
fi

# Create output directory
mkdir -p "$OUTPUT_DIR"

# Validate cached files if specified
if [[ -n "$USE_CACHED_REACT" ]]; then
    if [[ ! -f "$USE_CACHED_REACT" ]]; then
        echo -e "${RED}Error: Cached React endpoints file not found: $USE_CACHED_REACT${NC}"
        exit 1
    fi
    # Domains file not required when using cached react endpoints
elif [[ -n "$USE_CACHED_SUBS" ]]; then
    if [[ ! -f "$USE_CACHED_SUBS" ]]; then
        echo -e "${RED}Error: Cached subdomains file not found: $USE_CACHED_SUBS${NC}"
        exit 1
    fi
    # Domains file not required when using cached subdomains
else
    # Normal mode - domains file required
    if [[ -z "$ROOT_DOMAINS" ]]; then
        echo -e "${RED}Error: Domains file is required (-d)${NC}"
        echo -e "${YELLOW}Tip: Use --use-react FILE to skip discovery and use cached results${NC}"
        usage
    fi
    if [[ ! -f "$ROOT_DOMAINS" ]]; then
        echo -e "${RED}Error: Domains file not found: $ROOT_DOMAINS${NC}"
        exit 1
    fi
fi

if [[ -z "$PROXY_URL" ]]; then
    echo -e "${RED}Error: Proxy URL is required (-p or PROXY env var)${NC}"
    echo -e "${YELLOW}Set with: export PROXY=\"http://user:pass@p.webshare.io:80\"${NC}"
    usage
fi

# Check for required tools
check_tool() {
    if ! command -v "$1" &> /dev/null; then
        echo -e "${RED}Error: $1 not found. Install with:${NC}"
        echo "  $2"
        exit 1
    fi
}

# Check for ProjectDiscovery httpx (Go tool, not Python package)
check_httpx() {
    # First, try to find Go httpx in common Go bin locations
    GO_BIN_PATH=""
    if command -v go &> /dev/null; then
        GOPATH_BIN="$(go env GOPATH 2>/dev/null)/bin/httpx"
        if [[ -f "$GOPATH_BIN" ]]; then
            GO_BIN_PATH="$GOPATH_BIN"
        fi
    fi
    
    # Check if httpx command exists and is the Go tool
    HTTPX_CMD=""
    if command -v httpx &> /dev/null; then
        HTTPX_CMD="$(command -v httpx)"
        # Verify it's the Go tool by checking if -version works
        if "$HTTPX_CMD" -version &> /dev/null; then
            # It's the Go tool, use it
            return 0
        fi
    fi
    
    # If we found Go httpx in GOPATH, use that
    if [[ -n "$GO_BIN_PATH" && -f "$GO_BIN_PATH" ]]; then
        if "$GO_BIN_PATH" -version &> /dev/null; then
            # Export the path so it's used later
            export HTTPX_BIN="$GO_BIN_PATH"
            return 0
        fi
    fi
    
    # Neither found or wrong version
    echo -e "${RED}Error: httpx (ProjectDiscovery) not found or Python version is taking precedence${NC}"
    if [[ -n "$HTTPX_CMD" ]]; then
        echo -e "${YELLOW}Found httpx at: $HTTPX_CMD (appears to be Python package)${NC}"
    fi
    if [[ -n "$GO_BIN_PATH" && -f "$GO_BIN_PATH" ]]; then
        echo -e "${YELLOW}Go httpx found at: $GO_BIN_PATH but not in PATH${NC}"
        echo -e "${YELLOW}Solution: Add Go bin to PATH before venv: export PATH=\$(go env GOPATH)/bin:\$PATH${NC}"
    else
        echo -e "${YELLOW}Install with: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest${NC}"
    fi
    echo -e "${YELLOW}Note: Python venv's httpx is taking precedence. Consider:${NC}"
    echo -e "${YELLOW}  1. Deactivate venv when running scans, OR${NC}"
    echo -e "${YELLOW}  2. Uninstall Python httpx: pip uninstall httpx, OR${NC}"
    echo -e "${YELLOW}  3. Use full path: \$(go env GOPATH)/bin/httpx${NC}"
    exit 1
}

# Only check for subfinder if not using cached results
if [[ -z "$USE_CACHED_SUBS" && -z "$USE_CACHED_REACT" ]]; then
    check_tool "subfinder" "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
fi

# Only check for httpx if not using cached React endpoints
if [[ -z "$USE_CACHED_REACT" ]]; then
    check_httpx
    check_tool "jq" "sudo apt install jq -y"
fi

# Export proxy for child processes
export HTTP_PROXY="$PROXY_URL"
export HTTPS_PROXY="$PROXY_URL"
export http_proxy="$PROXY_URL"
export https_proxy="$PROXY_URL"

# File paths
# Add "re-scan" prefix and timestamp to output files when doing a rescan (to preserve history)
RESCAN_PREFIX=""
TIMESTAMP=""
if [[ -n "$USE_CACHED_REACT" || -n "$USE_CACHED_SUBS" ]]; then
    RESCAN_PREFIX="re-scan_"
    TIMESTAMP="_$(date +%Y%m%d_%H%M%S)"
fi

SUBS_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_subs.txt"
HTTPX_JSON="${OUTPUT_DIR}/${PROGRAM_NAME}_httpx.json"
REACT_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_react.txt"
RESULTS_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_${RESCAN_PREFIX}results${TIMESTAMP}.json"
CVE_ENRICHED_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_${RESCAN_PREFIX}cve_enriched${TIMESTAMP}.json"
REPORTS_DIR="${OUTPUT_DIR}/${PROGRAM_NAME}_${RESCAN_PREFIX}reports${TIMESTAMP}"

# Mask credentials for display
MASKED_PROXY=$(echo "$PROXY_URL" | sed 's|://[^:]*:[^@]*@|://****:****@|')

# Mask NVD API key for display (show first 4 and last 4 chars)
MASKED_NVD_KEY=""
if [[ -n "$NVD_API_KEY_ENV" ]]; then
    if [[ ${#NVD_API_KEY_ENV} -le 8 ]]; then
        MASKED_NVD_KEY="****"
    else
        MASKED_NVD_KEY="${NVD_API_KEY_ENV:0:4}****${NVD_API_KEY_ENV: -4}"
    fi
fi

# Only show banner and config if not in quiet mode
if [[ "$QUIET_MODE" != "true" ]]; then
    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════════════╗"
    echo "║                    React2Shell Scanner v2.30.0                       ║"
    echo "║                      CVE-2025-55182 Detector                         ║"
    echo "╠══════════════════════════════════════════════════════════════════════╣"
    echo "║  🎯 RCE Payloads  │  🔍 OS Fingerprint  │  🛡️ WAF Bypass  │  🔓 Auth  ║"
    echo "╚══════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
    echo ""

    # Show mode and input source
    if [[ -n "$USE_CACHED_REACT" ]]; then
        echo -e "[*] Mode: ${GREEN}RESCAN (using cached React endpoints)${NC}"
        echo -e "[*] React file: ${YELLOW}$USE_CACHED_REACT${NC}"
        echo -e "[*] Output files will be timestamped to preserve history"
        DOMAIN_COUNT="N/A"
    elif [[ -n "$USE_CACHED_SUBS" ]]; then
        echo -e "[*] Mode: ${GREEN}RESCAN (using cached subdomains)${NC}"
        echo -e "[*] Subs file: ${YELLOW}$USE_CACHED_SUBS${NC}"
        echo -e "[*] Output files will be timestamped to preserve history"
        DOMAIN_COUNT="N/A"
    else
        echo -e "[*] Mode: ${CYAN}FULL SCAN${NC}"
        echo -e "[*] Domains file: ${YELLOW}$ROOT_DOMAINS${NC}"
        # Count input domains
        DOMAIN_COUNT=$(grep -cv '^#\|^$' "$ROOT_DOMAINS" 2>/dev/null || echo "0")
        echo -e "[*] Input domains: ${YELLOW}$DOMAIN_COUNT${NC}"
    fi

    echo -e "[*] Program name: ${YELLOW}$PROGRAM_NAME${NC}"
    echo -e "[*] Output folder: ${YELLOW}$OUTPUT_DIR/${NC}"
    echo -e "[*] Proxy: ${YELLOW}$MASKED_PROXY${NC}"
    if [[ -n "$NVD_API_KEY_ENV" ]]; then
        echo -e "[*] NVD API key: ${YELLOW}$MASKED_NVD_KEY${NC}"
    else
        echo -e "[*] NVD API key: ${YELLOW}not set (using local CVE database)${NC}"
    fi
    if [[ -n "$CALLBACK_URL_ENV" ]]; then
        echo -e "[*] Callback URL: ${YELLOW}$CALLBACK_URL_ENV${NC}"
    else
        echo -e "[*] Callback URL: ${YELLOW}not set${NC}"
    fi
    # Display Anthropic API key status for AI analysis
    if [[ -n "$ANTHROPIC_API_KEY_ENV" ]]; then
        if [[ ${#ANTHROPIC_API_KEY_ENV} -le 8 ]]; then
            MASKED_ANTHROPIC_KEY="****"
        else
            MASKED_ANTHROPIC_KEY="${ANTHROPIC_API_KEY_ENV:0:4}****${ANTHROPIC_API_KEY_ENV: -4}"
        fi
        echo -e "[*] Anthropic API key: ${GREEN}$MASKED_ANTHROPIC_KEY (AI analysis enabled)${NC}"
    else
        echo -e "[*] Anthropic API key: ${YELLOW}not set (set ANTHROPIC_API_KEY for AI analysis)${NC}"
    fi
    echo ""
else
    # In quiet mode, still need to set DOMAIN_COUNT for later use
    if [[ -z "$USE_CACHED_REACT" && -z "$USE_CACHED_SUBS" ]]; then
        DOMAIN_COUNT=$(grep -cv '^#\|^$' "$ROOT_DOMAINS" 2>/dev/null || echo "0")
    else
        DOMAIN_COUNT="N/A"
    fi
fi

# Step 1: Subdomain enumeration (with proxy)
echo -e "${YELLOW}[1/5] Finding subdomains with Subfinder...${NC}"

if [[ -n "$USE_CACHED_REACT" ]]; then
    # Skip entirely when using cached React endpoints
    echo -e "      ${GREEN}⏭ Skipped (using cached React endpoints)${NC}"
    SUBDOMAIN_COUNT="N/A"
elif [[ -n "$USE_CACHED_SUBS" ]]; then
    # Use cached subdomains file
    # Only copy if source and destination are different
    if [[ "$USE_CACHED_SUBS" != "$SUBS_FILE" ]]; then
        cp "$USE_CACHED_SUBS" "$SUBS_FILE"
    fi
    SUBDOMAIN_COUNT=$(wc -l < "$SUBS_FILE")
    echo -e "      ${GREEN}✓ Using $SUBDOMAIN_COUNT cached subdomains${NC}"
else
    # Normal subfinder enumeration
    if [[ $DEPTH -gt 1 ]]; then
        echo -e "      ${CYAN}Using recursive mode with depth: $DEPTH${NC}"
        subfinder -dL "$ROOT_DOMAINS" -proxy "$PROXY_URL" -recursive -max-depth "$DEPTH" -o "$SUBS_FILE" -silent 2>/dev/null
    else
        subfinder -dL "$ROOT_DOMAINS" -proxy "$PROXY_URL" -o "$SUBS_FILE" -silent 2>/dev/null
    fi

    if [[ -f "$SUBS_FILE" && -s "$SUBS_FILE" ]]; then
        SUBDOMAIN_COUNT=$(wc -l < "$SUBS_FILE")
        echo -e "      ${GREEN}✓ Found $SUBDOMAIN_COUNT subdomains${NC}"
    else
        echo -e "      ${RED}✗ No subdomains found${NC}"
        SUBDOMAIN_COUNT=0
    fi
fi

# AI Subdomain Prediction (thorough mode only)
if [[ "$SCAN_MODE" == "thorough" && -n "$ANTHROPIC_API_KEY" && -f "$SUBS_FILE" && -s "$SUBS_FILE" ]]; then
    echo -e "      ${CYAN}[AI] Running subdomain prediction...${NC}"

    # Get first domain from ROOT_DOMAINS for prediction
    FIRST_DOMAIN=$(head -1 "$ROOT_DOMAINS" 2>/dev/null | tr -d ' ')

    if [[ -n "$FIRST_DOMAIN" ]]; then
        # Create temp file for predictions
        AI_PREDICTIONS="${OUTPUT_DIR}/${PROGRAM_NAME}_ai_predictions.txt"

        # Run AI prediction
        python3 -m src.discovery.predict_subdomains "$FIRST_DOMAIN" "$SUBS_FILE" "$AI_PREDICTIONS" 2>/dev/null

        if [[ -f "$AI_PREDICTIONS" && -s "$AI_PREDICTIONS" ]]; then
            AI_PRED_COUNT=$(wc -l < "$AI_PREDICTIONS")
            echo -e "      ${GREEN}✓ AI predicted $AI_PRED_COUNT new subdomains${NC}"

            # Append predictions to subs file
            cat "$AI_PREDICTIONS" >> "$SUBS_FILE"
            sort -u "$SUBS_FILE" -o "$SUBS_FILE"

            # Update count
            SUBDOMAIN_COUNT=$(wc -l < "$SUBS_FILE")
            echo -e "      ${GREEN}✓ Total subdomains: $SUBDOMAIN_COUNT${NC}"
        fi
    fi
fi
echo ""

# Step 2: HTTP probing with tech detection (with proxy)
echo -e "${YELLOW}[2/5] Detecting React/Next.js sites with httpx...${NC}"

if [[ -n "$USE_CACHED_REACT" ]]; then
    # Use cached React endpoints file
    # Only copy if source and destination are different
    if [[ "$USE_CACHED_REACT" != "$REACT_FILE" ]]; then
        cp "$USE_CACHED_REACT" "$REACT_FILE"
    fi
    REACT_COUNT=$(wc -l < "$REACT_FILE")
    echo -e "      ${GREEN}✓ Using $REACT_COUNT cached React endpoints${NC}"
elif [[ "$SUBDOMAIN_COUNT" == "0" ]]; then
    REACT_COUNT=0
    echo -e "      ${YELLOW}⚠ Skipped (no subdomains)${NC}"
elif [[ "$SUBDOMAIN_COUNT" != "N/A" && $SUBDOMAIN_COUNT -gt 0 ]]; then
    # Run httpx with tech detection and JSON output
    # Use HTTPX_BIN if set (Go tool path), otherwise use httpx from PATH
    HTTPX_CMD="${HTTPX_BIN:-httpx}"
    cat "$SUBS_FILE" | "$HTTPX_CMD" -proxy "$PROXY_URL" -silent -threads "$THREADS" \
        -tech-detect -json -o "$HTTPX_JSON" 2>/dev/null

    # Filter for React/Next.js sites and RSC frameworks using jq
    # Includes: Next.js, React, React Router RSC, Vite RSC, Parcel RSC, RedwoodSDK, Waku
    if [[ -f "$HTTPX_JSON" && -s "$HTTPX_JSON" ]]; then
        jq -r 'select(.tech[]? | test("Next\\.js|React|React Router|Vite|Parcel|Redwood|Waku|@vitejs/plugin-rsc|@parcel/rsc|rwsdk"; "i")) | .url' "$HTTPX_JSON" 2>/dev/null | \
            sort -u > "$REACT_FILE"

        if [[ -f "$REACT_FILE" && -s "$REACT_FILE" ]]; then
            REACT_COUNT=$(wc -l < "$REACT_FILE")
            echo -e "      ${GREEN}✓ Found $REACT_COUNT React/Next.js sites${NC}"
        else
            # Fallback: if no tech detected, use all live hosts
            jq -r '.url' "$HTTPX_JSON" 2>/dev/null | sort -u > "$REACT_FILE"
            REACT_COUNT=$(wc -l < "$REACT_FILE" 2>/dev/null || echo "0")
            echo -e "      ${YELLOW}⚠ No React/Next.js detected, scanning all $REACT_COUNT live hosts${NC}"
        fi
    else
        REACT_COUNT=0
        echo -e "      ${RED}✗ No live hosts found${NC}"
    fi
else
    REACT_COUNT=0
    echo -e "      ${YELLOW}⚠ Skipped (no subdomains)${NC}"
fi
echo ""

# Step 3: Scan for React2Shell (with proxy)
echo -e "${YELLOW}[3/5] Scanning for CVE-2025-55182 (React2Shell)...${NC}"
echo -e "[+] Using rotating proxy endpoint"
echo -e "    ${CYAN}$MASKED_PROXY${NC}"
echo ""

VULNERABLE_COUNT=0
RCE_CONFIRMED_COUNT=0
if [[ $REACT_COUNT -gt 0 ]]; then
    # Build scanner command with optional arguments (using new modular scanner)
    # REPORTS_DIR already defined above with proper rescan prefix/timestamp
    SCANNER_CMD=(python -m src.scan
        -f "$REACT_FILE"
        --proxy "$PROXY_URL"
        -v
        -o "$RESULTS_FILE"
        --report-dir "$REPORTS_DIR"
        -t 10
        --timeout 20
        --delay 1.0)

    # Add log file if logging enabled
    if [[ "$ENABLE_LOG" == "true" ]]; then
        LOG_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_scan_$(date +%Y%m%d_%H%M%S).log"
        SCANNER_CMD+=(--log-file "$LOG_FILE")
        echo -e "    ${CYAN}Logging to: $LOG_FILE${NC}"
    fi

    # Add CA cert if specified
    if [[ -n "$CA_CERT" ]]; then
        SCANNER_CMD+=(--ca-cert "$CA_CERT")
        echo -e "    ${CYAN}Using CA cert: $CA_CERT${NC}"
    fi

    # v2.22 - Add aggressive mode options
    if [[ -n "$CALLBACK_URL" ]]; then
        SCANNER_CMD+=(--callback "$CALLBACK_URL")
        echo -e "    ${CYAN}Callback URL: $CALLBACK_URL${NC}"
    fi

    if [[ "$SAFE_MODE" == "true" ]]; then
        SCANNER_CMD+=(--safe-mode)
        echo -e "    ${YELLOW}Safe mode enabled (no RCE payload testing)${NC}"
    else
        echo -e "    ${RED}Aggressive mode: RCE payload testing ENABLED${NC}"
    fi

    if [[ "$NO_PAYLOAD_TEST" == "true" ]]; then
        SCANNER_CMD+=(--no-payload-test)
    fi

    if [[ "$NO_WAF_BYPASS" == "true" ]]; then
        SCANNER_CMD+=(--no-waf-bypass)
    fi

    # Add AI scan mode
    case "$SCAN_MODE" in
        "fast")
            SCANNER_CMD+=(--fast)
            ;;
        "smart")
            SCANNER_CMD+=(--smart)
            echo -e "    ${YELLOW}AI Mode: --smart (Static first, AI fallback)${NC}"
            ;;
        "thorough")
            SCANNER_CMD+=(--thorough)
            echo -e "    ${RED}AI Mode: --thorough (Full AI assistance)${NC}"
            ;;
    esac

    # Add notification webhook
    if [[ -n "$NOTIFY_WEBHOOK" ]]; then
        SCANNER_CMD+=(--notify "$NOTIFY_WEBHOOK")
        echo -e "    ${GREEN}Notifications: enabled${NC}"
    fi

    # Add resume options
    if [[ "$RESUME_SCAN" == "true" ]]; then
        SCANNER_CMD+=(--resume)
        echo -e "    ${GREEN}Resume: enabled${NC}"
    fi

    if [[ "$NO_RESUME" == "true" ]]; then
        SCANNER_CMD+=(--no-resume)
    fi

    # Run the scanner
    "${SCANNER_CMD[@]}"

    # Count vulnerable sites
    if [[ -f "$RESULTS_FILE" ]]; then
        VULNERABLE_COUNT=$(jq '[.[] | select(.vulnerable == true)] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
        RCE_CONFIRMED_COUNT=$(jq '[.[] | select(.rce_confirmed == true)] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    fi
else
    echo -e "      ${YELLOW}⚠ Skipped (no React/Next.js targets)${NC}"
    echo "[]" > "$RESULTS_FILE"
fi
echo ""

# Step 4: CVE Correlation
echo -e "${YELLOW}[4/5] Correlating findings with CVE database...${NC}"

CVE_COUNT=0
OS_COUNT_WINDOWS=0
OS_COUNT_LINUX=0
OS_COUNT_UNKNOWN=0

# Count OS types from all results (not just vulnerable ones)
if [[ -f "$RESULTS_FILE" ]] && command -v jq &> /dev/null; then
    # Count from os_detected field
    OS_COUNT_WINDOWS=$(jq '[.[] | select(.os_detected.os == "windows")] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    OS_COUNT_LINUX=$(jq '[.[] | select(.os_detected.os == "linux")] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    OS_COUNT_UNKNOWN=$(jq '[.[] | select(.os_detected.os == "unknown" or .os_detected == null)] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    
    # Also check rce_test.os_detected for RCE confirmed targets (may not be in os_detected)
    RCE_WINDOWS=$(jq '[.[] | select(.rce_test.os_detected.os == "windows" and (.os_detected.os != "windows" or .os_detected == null))] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    RCE_LINUX=$(jq '[.[] | select(.rce_test.os_detected.os == "linux" and (.os_detected.os != "linux" or .os_detected == null))] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    
    # Add RCE-only counts (avoid double counting)
    OS_COUNT_WINDOWS=$((OS_COUNT_WINDOWS + RCE_WINDOWS))
    OS_COUNT_LINUX=$((OS_COUNT_LINUX + RCE_LINUX))
fi

if [[ -f "$RESULTS_FILE" && $VULNERABLE_COUNT -gt 0 && "$CORRELATE_CVES" == "true" ]]; then
    
    # Build correlator command (using new modular CVE correlator)
    # Note: CVE correlation is now integrated into the scanner, but we can still use the module programmatically
    # For now, we'll skip the separate CVE correlation step as it's integrated into scan results
    echo -e "      ${CYAN}CVE correlation integrated into scan results${NC}"
    echo -e "      ${YELLOW}Note: CVE correlation is now part of the scanner output${NC}"
    
    # Copy results to CVE enriched file for compatibility
    if [[ -f "$RESULTS_FILE" ]]; then
        cp "$RESULTS_FILE" "$CVE_ENRICHED_FILE"
    fi

    # Count correlated CVEs
    if [[ -f "$CVE_ENRICHED_FILE" ]]; then
        CVE_COUNT=$(jq '.cve_summary | length' "$CVE_ENRICHED_FILE" 2>/dev/null || echo "0")
        echo -e "      ${GREEN}✓ Correlated $CVE_COUNT CVEs with findings${NC}"
    fi
elif [[ "$CORRELATE_CVES" == "false" ]]; then
    echo -e "      ${YELLOW}⚠ CVE correlation disabled${NC}"
else
    echo -e "      ${YELLOW}⚠ Skipped (no vulnerable targets)${NC}"
fi
echo ""

# Step 5: Generate reports
echo -e "${YELLOW}[5/5] Generating bug bounty reports...${NC}"

REPORT_COUNT=0
if [[ -f "$RESULTS_FILE" && $VULNERABLE_COUNT -gt 0 ]]; then
    python -m src.reporting.cli \
        -i "$RESULTS_FILE" \
        -o "$REPORTS_DIR" \
        --confidence medium 2>/dev/null

    REPORT_COUNT=$(find "$REPORTS_DIR" -name "*.md" -o -name "*.txt" 2>/dev/null | wc -l || echo "0")
    echo -e "      ${GREEN}✓ Generated $REPORT_COUNT reports${NC}"
else
    mkdir -p "$REPORTS_DIR"
    echo -e "      ${YELLOW}⚠ No vulnerable sites to report${NC}"
fi
echo ""

# Summary
echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}Summary:${NC}"
echo -e "  • Input domains:       ${YELLOW}$DOMAIN_COUNT${NC}"
echo -e "  • Total subdomains:    ${YELLOW}$SUBDOMAIN_COUNT${NC}"
echo -e "  • React/Next.js sites: ${YELLOW}$REACT_COUNT${NC}"
if [[ $VULNERABLE_COUNT -gt 0 ]]; then
    echo -e "  • ${RED}Vulnerable sites:    $VULNERABLE_COUNT${NC}"
    if [[ $RCE_CONFIRMED_COUNT -gt 0 ]]; then
        echo -e "      - ${RED}RCE Confirmed:     $RCE_CONFIRMED_COUNT${NC}"
    fi
    if [[ $VULNERABLE_COUNT -gt $RCE_CONFIRMED_COUNT ]]; then
        INDICATOR_COUNT=$((VULNERABLE_COUNT - RCE_CONFIRMED_COUNT))
        echo -e "      - ${YELLOW}Indicators only:   $INDICATOR_COUNT${NC}"
    fi
    
    # List vulnerable sites with vulnerability details
    if [[ -f "$RESULTS_FILE" ]] && command -v jq &> /dev/null; then
        echo ""
        echo -e "  ${CYAN}Vulnerable Sites:${NC}"
        # RCE confirmed sites first
        if [[ $RCE_CONFIRMED_COUNT -gt 0 ]]; then
            echo -e "    ${RED}RCE Confirmed:${NC}"
            jq -r '.[] | select(.rce_confirmed == true) | 
                "      - " + .url + 
                " (CVE-2025-55182 - RCE confirmed)"' "$RESULTS_FILE" 2>/dev/null | head -10
        fi
        # Indicator-based vulnerable sites with details
        if [[ $VULNERABLE_COUNT -gt $RCE_CONFIRMED_COUNT ]]; then
            echo -e "    ${YELLOW}Indicators Found:${NC}"
            jq -r '.[] | select(.vulnerable == true and (.rce_confirmed != true)) | 
                .url as $url |
                (.confidence // "unknown") as $conf |
                (.findings.react_version // .package_info.react_version // "") as $react_ver |
                (.assessment_reason // "") as $reason |
                (.score_factors // [] | join("; ") | .[0:80]) as $factors |
                (if $react_ver != "" then "React " + $react_ver + " - CVE-2025-55182 indicators"
                 elif $factors != "" then $factors
                 elif $reason != "" then ($reason | split(":")[1:] | join(":") | ltrimstr(" ") | .[0:80])
                 else "Vulnerable indicators detected" end) as $vuln |
                "      - " + $url + "\n        → " + $vuln + " (" + $conf + " confidence)"' "$RESULTS_FILE" 2>/dev/null | head -20
        fi
        if [[ $VULNERABLE_COUNT -gt 10 ]]; then
            echo -e "    ${YELLOW}... and $((VULNERABLE_COUNT - 10)) more (see results JSON for full list)${NC}"
        fi
    fi
else
    echo -e "  • Vulnerable sites:    ${GREEN}0${NC}"
fi
if [[ $CVE_COUNT -gt 0 ]]; then
    echo -e "  • ${RED}Related CVEs:        $CVE_COUNT${NC}"
fi
# OS count summary
if [[ $OS_COUNT_WINDOWS -gt 0 || $OS_COUNT_LINUX -gt 0 || $OS_COUNT_UNKNOWN -gt 0 ]]; then
    echo -e "  • OS Fingerprinting:"
    if [[ $OS_COUNT_WINDOWS -gt 0 ]]; then
        echo -e "      - Windows:          ${YELLOW}$OS_COUNT_WINDOWS${NC}"
    fi
    if [[ $OS_COUNT_LINUX -gt 0 ]]; then
        echo -e "      - Linux:            ${YELLOW}$OS_COUNT_LINUX${NC}"
    fi
    if [[ $OS_COUNT_UNKNOWN -gt 0 ]]; then
        echo -e "      - Unknown:          ${YELLOW}$OS_COUNT_UNKNOWN${NC}"
    fi
fi

# WAF and Auth Bypass Statistics
if [[ -f "$RESULTS_FILE" ]] && command -v jq &> /dev/null; then
    # Count WAF bypass blocks (from RCE test attempts)
    WAF_BYPASS_BLOCKS=$(jq '[.[] | select(.rce_test.all_attempts[]? | .waf_bypass == true and .bypass_status == 403 and (.bypass_rce_check.confirmed // false) == false)] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    
    # Count auth bypass blocks (all attempts failed)
    AUTH_BYPASS_BLOCKS=$(jq '[.[] | select(.auth_bypass.tested == true and .auth_bypass.total_bypasses_attempted > 0 and .auth_bypass.successful_bypass_count == 0)] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    
    # Collect all detected WAF types
    DETECTED_WAFS=$(jq -r '[.[] | select(.waf_protection.waf_types_detected != null) | .waf_protection.waf_types_detected[]] | unique | .[]' "$RESULTS_FILE" 2>/dev/null | sort -u | tr '\n' ',' | sed 's/,$//')
    
    # Collect all detected cloud providers
    DETECTED_CLOUD_PROVIDERS=$(jq -r '[.[] | select(.cloud_provider.providers_detected != null) | .cloud_provider.providers_detected[]] | unique | .[]' "$RESULTS_FILE" 2>/dev/null | sort -u | tr '\n' ',' | sed 's/,$//')
    
    # Count cloud providers (top 3)
    AWS_COUNT=$(jq '[.[] | select(.cloud_provider.provider == "AWS")] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    GCP_COUNT=$(jq '[.[] | select(.cloud_provider.provider == "Google Cloud")] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    AZURE_COUNT=$(jq '[.[] | select(.cloud_provider.provider == "Azure")] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    
    # Count other/unknown cloud providers
    OTHER_CLOUD_COUNT=$(jq '[.[] | select(.cloud_provider.provider != null and .cloud_provider.provider != "AWS" and .cloud_provider.provider != "Google Cloud" and .cloud_provider.provider != "Azure")] | length' "$RESULTS_FILE" 2>/dev/null || echo "0")
    
    # Get list of other providers
    OTHER_PROVIDERS=$(jq -r '[.[] | select(.cloud_provider.provider != null and .cloud_provider.provider != "AWS" and .cloud_provider.provider != "Google Cloud" and .cloud_provider.provider != "Azure") | .cloud_provider.provider] | unique | .[]' "$RESULTS_FILE" 2>/dev/null | sort -u | tr '\n' ',' | sed 's/,$//')
    
    TOTAL_CLOUD_COUNT=$((AWS_COUNT + GCP_COUNT + AZURE_COUNT + OTHER_CLOUD_COUNT))
    
    if [[ -n "$DETECTED_WAFS" || $WAF_BYPASS_BLOCKS -gt 0 || $AUTH_BYPASS_BLOCKS -gt 0 ]]; then
        echo -e "  • Bypass Statistics:"
        if [[ $WAF_BYPASS_BLOCKS -gt 0 ]]; then
            echo -e "      - WAF bypasses blocked: ${YELLOW}$WAF_BYPASS_BLOCKS${NC}"
        fi
        if [[ $AUTH_BYPASS_BLOCKS -gt 0 ]]; then
            echo -e "      - Auth bypasses blocked: ${YELLOW}$AUTH_BYPASS_BLOCKS${NC}"
        fi
        if [[ -n "$DETECTED_WAFS" ]]; then
            echo -e "  • WAF Fingerprinting:"
            echo -e "      - Detected WAFs: ${YELLOW}$DETECTED_WAFS${NC}"
        fi
    fi
    
    if [[ -n "$DETECTED_CLOUD_PROVIDERS" || $TOTAL_CLOUD_COUNT -gt 0 ]]; then
        echo -e "  • Cloud Provider Fingerprinting:"
        if [[ -n "$DETECTED_CLOUD_PROVIDERS" ]]; then
            echo -e "      - Detected providers: ${YELLOW}$DETECTED_CLOUD_PROVIDERS${NC}"
        fi
        if [[ $TOTAL_CLOUD_COUNT -gt 0 ]]; then
            echo -e "      - Total cloud hosts: ${YELLOW}$TOTAL_CLOUD_COUNT${NC}"
            if [[ $AWS_COUNT -gt 0 ]]; then
                echo -e "        - AWS: ${YELLOW}$AWS_COUNT${NC}"
            fi
            if [[ $GCP_COUNT -gt 0 ]]; then
                echo -e "        - Google Cloud: ${YELLOW}$GCP_COUNT${NC}"
            fi
            if [[ $AZURE_COUNT -gt 0 ]]; then
                echo -e "        - Azure: ${YELLOW}$AZURE_COUNT${NC}"
            fi
            if [[ $OTHER_CLOUD_COUNT -gt 0 ]]; then
                echo -e "        - Other providers: ${YELLOW}$OTHER_CLOUD_COUNT${NC}"
                if [[ -n "$OTHER_PROVIDERS" ]]; then
                    echo -e "          (${YELLOW}$OTHER_PROVIDERS${NC})"
                fi
            fi
        fi
    fi
fi

echo -e "${CYAN}═══════════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "Output files:"
# Only show subdomains/httpx files if they were created/updated in this run
if [[ -z "$USE_CACHED_REACT" ]]; then
    if [[ -z "$USE_CACHED_SUBS" ]]; then
        echo -e "  • Subdomains:  ${YELLOW}$SUBS_FILE${NC}"
    else
        echo -e "  • Subdomains:  ${YELLOW}$SUBS_FILE${NC} (cached)"
    fi
    echo -e "  • Tech detect: ${YELLOW}$HTTPX_JSON${NC}"
    echo -e "  • React sites: ${YELLOW}$REACT_FILE${NC}"
else
    echo -e "  • React sites: ${YELLOW}$REACT_FILE${NC} (cached)"
fi
echo -e "  • Results:     ${YELLOW}$RESULTS_FILE${NC}"
if [[ -f "$CVE_ENRICHED_FILE" ]]; then
    echo -e "  • CVE Report:  ${YELLOW}$CVE_ENRICHED_FILE${NC}"
fi
echo -e "  • Reports:     ${YELLOW}$REPORTS_DIR/${NC}"
echo ""

# Step 6: AI-Powered Post-Scan Analysis (if API key available and vulnerable sites found)
if [[ -n "$ANTHROPIC_API_KEY_ENV" && -f "$RESULTS_FILE" && $VULNERABLE_COUNT -gt 0 ]]; then
    echo -e "${YELLOW}[6/6] Generating AI-powered post-scan analysis...${NC}"
    
    ANALYSIS_FILE="${OUTPUT_DIR}/${PROGRAM_NAME}_${RESCAN_PREFIX}ai_analysis${TIMESTAMP}.md"
    
    # Prepare summary stats for AI
    SUMMARY_STATS=$(jq -n \
        --argjson total "$(jq 'length' "$RESULTS_FILE" 2>/dev/null || echo 0)" \
        --argjson vulnerable "$VULNERABLE_COUNT" \
        --argjson rce_confirmed "$RCE_CONFIRMED_COUNT" \
        --argjson indicator "$((VULNERABLE_COUNT - RCE_CONFIRMED_COUNT))" \
        --argjson cve_count "$CVE_COUNT" \
        '{
            total_targets: $total,
            vulnerable_count: $vulnerable,
            rce_confirmed_count: $rce_confirmed,
            indicator_count: $indicator,
            cve_count: $cve_count
        }' 2>/dev/null)
    
    # Generate AI analysis using Python module
    python3 -m src.reporting.post_scan_analysis \
        --input "$RESULTS_FILE" \
        --output "$ANALYSIS_FILE" \
        --summary-stats "$SUMMARY_STATS" 2>/dev/null
    
    if [[ $? -eq 0 && -f "$ANALYSIS_FILE" ]]; then
        echo -e "      ${GREEN}✓ Analysis saved to: $ANALYSIS_FILE${NC}"
    else
        echo -e "      ${YELLOW}⚠ Analysis generation failed or unavailable${NC}"
    fi
    
    if [[ -f "$ANALYSIS_FILE" ]]; then
        echo -e "      ${CYAN}📄 View analysis: cat $ANALYSIS_FILE${NC}"
    fi
    echo ""
elif [[ $VULNERABLE_COUNT -gt 0 && -z "$ANTHROPIC_API_KEY_ENV" ]]; then
    echo -e "${CYAN}[TIP] Set ANTHROPIC_API_KEY for AI-powered post-scan analysis and testing recommendations${NC}"
    echo ""
fi

# Exit with appropriate code
if [[ $VULNERABLE_COUNT -gt 0 ]]; then
    echo -e "${RED}[!] URGENT: Submit findings immediately due to active exploitation${NC}"
    exit 0
else
    exit 0
fi
