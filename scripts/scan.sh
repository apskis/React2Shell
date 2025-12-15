#!/bin/bash
#
# scan.sh - React2Shell Scanner Wrapper
# Simplified interface for attack surface scanning with AI-adaptive bypasses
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
NOTIFY_WEBHOOK_ENV="${NOTIFY_WEBHOOK:-}"

# Print banner
print_banner() {
    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════════════╗"
    echo "║                    React2Shell Scanner v2.30.0                       ║"
    echo "║                      CVE-2025-55182 Detector                         ║"
    echo "╠══════════════════════════════════════════════════════════════════════╣"
    echo "║  🎯 RCE Payloads  │  🔍 OS Fingerprint  │  🛡️ WAF Bypass  │  🔓 Auth  ║"
    echo "╚══════════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Print usage
usage() {
    echo "Usage: $0 DOMAINS_FILE OUTPUT_PREFIX [--fast|--smart|--thorough] [OPTIONS]"
    echo "       $0 OUTPUT_PREFIX --use-react FILE -o SCAN_FOLDER [OPTIONS]"
    echo ""
    echo "Arguments:"
    echo "  DOMAINS_FILE     Root domains file (one domain per line)"
    echo "  OUTPUT_PREFIX    Program/target name (e.g., 'google-ai')"
    echo "                   Creates folder: OUTPUT_PREFIX-scan/"
    echo ""
    echo "AI Scan Modes (choose one):"
    echo "  --fast           Static bypasses only, no AI (free, default)"
    echo "  --smart          Static first, AI fallback when blocked (~\$1/1k targets)"
    echo "  --thorough       Full AI assistance (~\$5-10/1k targets)"
    echo ""
    echo "Output Structure:"
    echo "  Each scan creates a dedicated folder: {OUTPUT_PREFIX}-scan/"
    echo "  All output files are stored inside this folder."
    echo ""
    echo "Cache/Resume Options (skip discovery stages):"
    echo "  --use-subs [FILE]  Skip subfinder, use cached subdomains file"
    echo "                     (Auto-detects from scan folder if FILE omitted)"
    echo "  --use-react [FILE] Skip subfinder+httpx, use cached React endpoints"
    echo "                     (Auto-detects from scan folder if FILE omitted)"
    echo ""
    echo "  TIP: Use -o to specify which program's folder to use for rescans"
    echo ""
    echo "Options:"
    echo "  -p, --proxy URL  Rotating proxy URL (or set PROXY env var)"
    echo "  -t, --threads N  Number of threads (default: 50)"
    echo "  -o, --output DIR Output directory (default: OUTPUT_PREFIX-scan)"
    echo "  -d, --depth N    Subdomain scanning depth (default: 1, max: 5)"
    echo "  -l, --log        Enable logging to file (saves all output)"
    echo "  --ca-cert FILE   Custom CA certificate for internal domains"
    echo "  --no-correlate   Disable CVE correlation (enabled by default)"
    echo "  -h, --help       Show this help message"
    echo ""
    echo "Environment Variables:"
    echo "  PROXY            Proxy URL (required)"
    echo "  CALLBACK_URL     Webhook URL for RCE verification (optional)"
    echo "  NVD_API_KEY      NVD API key for enhanced CVE lookups (optional)"
    echo "  ANTHROPIC_API_KEY  API key for AI features (required for --smart/--thorough)"
    echo ""
    echo "Aggressive Mode Options (enabled by default):"
    echo "  --callback URL   Callback URL for RCE verification"
    echo "  --safe-mode      Disable active RCE testing (indicator-only)"
    echo "  --no-payload-test  Disable RCE payload testing"
    echo "  --no-waf-bypass    Disable WAF bypass attempts"
    echo ""
    echo "Notification Options:"
    echo "  --notify URL     Discord/Slack webhook URL for notifications"
    echo "                   Or set NOTIFY_WEBHOOK environment variable"
    echo ""
    echo "Resume Options:"
    echo "  --resume         Resume interrupted scan from saved state"
    echo "  --no-resume      Start fresh scan even if state exists"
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
    echo "  # Full scan - creates google-ai-scan/ folder with all results"
    echo "  export PROXY=\"http://user:pass@p.webshare.io:80\""
    echo "  $0 google_domains.txt google-ai"
    echo ""
    echo "  # RE-SCAN using cached React endpoints (auto-detects file in scan folder)"
    echo "  $0 google-ai --use-react -o google-ai-scan"
    echo ""
    echo "  # RE-SCAN with explicit file path"
    echo "  $0 google-ai --use-react google-ai-scan/google-ai_react.txt -o google-ai-scan"
    echo ""
    echo "  # RE-SCAN using cached subdomains"
    echo "  $0 google-ai --use-subs -o google-ai-scan"
    echo ""
    echo "  # Scan with NVD API for live CVE lookups"
    echo "  export NVD_API_KEY=\"your-api-key\""
    echo "  $0 domains.txt scan-name"
    echo ""
    echo "  # Scan without CVE correlation"
    echo "  $0 domains.txt scan-name --no-correlate"
    echo ""
    echo "Pipeline:"
    echo "  [1/5] Subfinder     → Subdomain enumeration (via proxy)"
    echo "  [2/5] httpx         → Tech detection for React/Next.js (via proxy)"
    echo "  [3/5] Scanner       → CVE-2025-55182 detection (via proxy)"
    echo "  [4/5] CVE Correlate → Map findings to known CVEs (NVD + local DB)"
    echo "  [5/5] Reports       → Bug bounty report generation"
    exit 1
}

# Default values
THREADS=50
OUTPUT_DIR=""  # Will be set to {OUTPUT_PREFIX}-scan if not specified
DEPTH=1
ENABLE_LOG=false
CA_CERT=""
CORRELATE_CVES=true
USE_CACHED_SUBS=""
USE_CACHED_REACT=""
# v2.25.0 Aggressive mode options
CALLBACK_URL="${CALLBACK_URL_ENV}"
SAFE_MODE=false
NO_PAYLOAD_TEST=false
NO_WAF_BYPASS=false
# v2.31.0 AI Scan Modes
SCAN_MODE="fast"  # Default mode (fast, smart, thorough)
# v2.33.0 Notifications
NOTIFY_WEBHOOK="${NOTIFY_WEBHOOK_ENV}"
# v2.34.0 Resume
RESUME_SCAN=false
NO_RESUME=false

# Check for help first
if [[ "$1" == "-h" || "$1" == "--help" || -z "$1" ]]; then
    print_banner
    usage
fi

# Check if first arg looks like an option (for --use-react/--use-subs mode)
# In that mode, the command is: scan.sh OUTPUT_PREFIX --use-react FILE
if [[ "$1" == --* ]]; then
    echo -e "${RED}Error: First argument must be DOMAINS_FILE or OUTPUT_PREFIX${NC}"
    usage
fi

# Peek ahead to detect cache mode (OUTPUT_PREFIX --use-react FILE)
# vs normal mode (DOMAINS_FILE OUTPUT_PREFIX)
CACHE_MODE=false
for arg in "$@"; do
    if [[ "$arg" == "--use-react" || "$arg" == "--use-subs" ]]; then
        CACHE_MODE=true
        break
    fi
done

if [[ "$CACHE_MODE" == "true" ]]; then
    # Cache mode: first arg is OUTPUT_PREFIX only
    OUTPUT_PREFIX="$1"
    DOMAINS_FILE=""
    shift 1
else
    # Normal mode: first two args are DOMAINS_FILE OUTPUT_PREFIX
    DOMAINS_FILE="$1"
    OUTPUT_PREFIX="$2"
    shift 2 2>/dev/null || true
fi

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

# Validate arguments
if [[ -z "$OUTPUT_PREFIX" ]]; then
    echo -e "${RED}Error: Output prefix is required${NC}"
    usage
fi

# Set default output directory to {OUTPUT_PREFIX}-scan if not specified
if [[ -z "$OUTPUT_DIR" ]]; then
    OUTPUT_DIR="${OUTPUT_PREFIX}-scan"
fi

# Auto-construct cache file paths if set to "AUTO" (using output folder)
if [[ "$USE_CACHED_REACT" == "AUTO" ]]; then
    USE_CACHED_REACT="${OUTPUT_DIR}/${OUTPUT_PREFIX}_react.txt"
fi
if [[ "$USE_CACHED_SUBS" == "AUTO" ]]; then
    USE_CACHED_SUBS="${OUTPUT_DIR}/${OUTPUT_PREFIX}_subs.txt"
fi

# Validate cached files if specified
if [[ -n "$USE_CACHED_REACT" ]]; then
    if [[ ! -f "$USE_CACHED_REACT" ]]; then
        echo -e "${RED}Error: Cached React endpoints file not found: $USE_CACHED_REACT${NC}"
        echo -e "${YELLOW}Current directory: $(pwd)${NC}"
        echo -e "${YELLOW}Looking for: $(realpath "$USE_CACHED_REACT" 2>/dev/null || echo "$USE_CACHED_REACT")${NC}"
        echo -e "${YELLOW}Tip: Use a path relative to where you run the script from${NC}"
        exit 1
    fi
elif [[ -n "$USE_CACHED_SUBS" ]]; then
    if [[ ! -f "$USE_CACHED_SUBS" ]]; then
        echo -e "${RED}Error: Cached subdomains file not found: $USE_CACHED_SUBS${NC}"
        echo -e "${YELLOW}Current directory: $(pwd)${NC}"
        echo -e "${YELLOW}Looking for: $(realpath "$USE_CACHED_SUBS" 2>/dev/null || echo "$USE_CACHED_SUBS")${NC}"
        echo -e "${YELLOW}Tip: Use a path relative to where you run the script from${NC}"
        exit 1
    fi
else
    # Normal mode - domains file required
    if [[ -z "$DOMAINS_FILE" ]]; then
        echo -e "${RED}Error: Domains file is required${NC}"
        echo -e "${YELLOW}Tip: Use --use-react FILE to skip discovery and use cached results${NC}"
        usage
    fi
    if [[ ! -f "$DOMAINS_FILE" ]]; then
        echo -e "${RED}Error: Domains file not found: $DOMAINS_FILE${NC}"
        exit 1
    fi
fi

if [[ -z "$PROXY_URL" ]]; then
    echo -e "${RED}Error: Proxy URL is required${NC}"
    echo ""
    echo -e "${YELLOW}Set the PROXY environment variable:${NC}"
    echo "  export PROXY=\"http://username:password@p.webshare.io:80\""
    echo ""
    echo -e "${YELLOW}Or pass it as an argument:${NC}"
    if [[ -n "$USE_CACHED_REACT" || -n "$USE_CACHED_SUBS" ]]; then
        echo "  $0 $OUTPUT_PREFIX --use-react FILE -p \"http://user:pass@p.webshare.io:80\""
    else
        echo "  $0 $DOMAINS_FILE $OUTPUT_PREFIX -p \"http://user:pass@p.webshare.io:80\""
    fi
    exit 1
fi

# Export PROXY for child scripts
export PROXY="$PROXY_URL"

# Check dependencies
check_deps() {
    local missing=0

    # Only check for subfinder if not using cached results
    if [[ -z "$USE_CACHED_SUBS" && -z "$USE_CACHED_REACT" ]]; then
        if ! command -v subfinder &> /dev/null; then
            echo -e "${RED}[!] subfinder not found${NC}"
            echo "    Install: go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
            missing=1
        fi
    fi

    # Only check for httpx/jq if not using cached React endpoints
    if [[ -z "$USE_CACHED_REACT" ]]; then
        # Try to find Go httpx explicitly
        GO_HTTPX=""
        if command -v go &> /dev/null; then
            GO_HTTPX="$(go env GOPATH 2>/dev/null)/bin/httpx"
        fi
        
        if [[ -n "$GO_HTTPX" && -f "$GO_HTTPX" ]] && "$GO_HTTPX" -version &> /dev/null; then
            # Go httpx found and works
            :
        elif command -v httpx &> /dev/null && httpx -version &> /dev/null; then
            # httpx in PATH is the Go tool
            :
        else
            echo -e "${RED}[!] httpx (ProjectDiscovery) not found or Python version is taking precedence${NC}"
            echo "    Install: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
            if [[ -n "$GO_HTTPX" && -f "$GO_HTTPX" ]]; then
                echo "    Go httpx found at: $GO_HTTPX but not in PATH"
                echo "    Add to PATH: export PATH=\$(go env GOPATH)/bin:\$PATH"
            fi
            echo "    Note: Python venv's httpx may be taking precedence"
            missing=1
        fi

        if ! command -v jq &> /dev/null; then
            echo -e "${RED}[!] jq not found${NC}"
            echo "    Install: sudo apt install jq -y"
            missing=1
        fi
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

# Show mode and input source
if [[ -n "$USE_CACHED_REACT" ]]; then
    echo -e "[*] Mode: ${GREEN}RESCAN (using cached React endpoints)${NC}"
    echo -e "[*] React file: ${YELLOW}$USE_CACHED_REACT${NC}"
elif [[ -n "$USE_CACHED_SUBS" ]]; then
    echo -e "[*] Mode: ${GREEN}RESCAN (using cached subdomains)${NC}"
    echo -e "[*] Subs file: ${YELLOW}$USE_CACHED_SUBS${NC}"
else
    echo -e "[*] Mode: ${CYAN}FULL SCAN${NC}"
    echo -e "[*] Domains file: ${YELLOW}$DOMAINS_FILE${NC}"
fi
echo -e "[*] Program name: ${YELLOW}$OUTPUT_PREFIX${NC}"
echo -e "[*] Output folder: ${YELLOW}$OUTPUT_DIR/${NC}"

# Mask proxy for display
MASKED_PROXY=$(echo "$PROXY_URL" | sed 's|://[^:]*:[^@]*@|://****:****@|' 2>/dev/null || echo "$PROXY_URL")
echo -e "[*] Proxy: ${YELLOW}$MASKED_PROXY${NC}"

# Mask NVD API key for display (show first 4 and last 4 chars)
if [[ -n "$NVD_API_KEY_ENV" ]]; then
    if [[ ${#NVD_API_KEY_ENV} -le 8 ]]; then
        MASKED_NVD_KEY="****"
    else
        MASKED_NVD_KEY="${NVD_API_KEY_ENV:0:4}****${NVD_API_KEY_ENV: -4}"
    fi
    echo -e "[*] NVD API key: ${YELLOW}$MASKED_NVD_KEY${NC}"
else
    echo -e "[*] NVD API key: ${YELLOW}not set (using local CVE database)${NC}"
fi

if [[ -n "$CALLBACK_URL_ENV" ]]; then
    echo -e "[*] Callback URL: ${YELLOW}$CALLBACK_URL_ENV${NC}"
else
    echo -e "[*] Callback URL: ${YELLOW}not set${NC}"
fi

# Display Anthropic API key status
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

# Check dependencies silently
check_deps

# Create output directory
mkdir -p "$OUTPUT_DIR"

# Get the directory where this script is located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Build scan command with optional arguments
SCAN_CMD=("$SCRIPT_DIR/scan_program.sh"
    -n "$OUTPUT_PREFIX"
    -p "$PROXY_URL"
    -t "$THREADS"
    -o "$OUTPUT_DIR"
    --depth "$DEPTH"
    --quiet)

# Add domains file OR cached file option
if [[ -n "$USE_CACHED_REACT" ]]; then
    SCAN_CMD+=(--use-react "$USE_CACHED_REACT")
elif [[ -n "$USE_CACHED_SUBS" ]]; then
    SCAN_CMD+=(--use-subs "$USE_CACHED_SUBS")
else
    SCAN_CMD+=(-d "$DOMAINS_FILE")
fi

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

# Add CVE correlation (enabled by default)
if [[ "$CORRELATE_CVES" == "true" ]]; then
    SCAN_CMD+=(--correlate-cves)
    echo -e "[*] CVE Correlation: ${GREEN}enabled${NC}"
    if [[ -n "$NVD_API_KEY" ]]; then
        echo -e "[*] NVD API Key: ${GREEN}configured${NC}"
    else
        echo -e "[*] NVD API Key: ${YELLOW}not set (using local DB only)${NC}"
    fi
else
    echo -e "[*] CVE Correlation: ${YELLOW}disabled${NC}"
fi

# v2.22 - Add aggressive mode options
if [[ -n "$CALLBACK_URL" ]]; then
    SCAN_CMD+=(--callback "$CALLBACK_URL")
fi

if [[ "$SAFE_MODE" == "true" ]]; then
    SCAN_CMD+=(--safe-mode)
    echo -e "[*] Mode: ${YELLOW}SAFE (indicator-only)${NC}"
else
    echo -e "[*] Mode: ${RED}AGGRESSIVE (RCE payload testing)${NC}"
fi

# Add AI scan mode
case "$SCAN_MODE" in
    "fast")
        SCAN_CMD+=(--fast)
        echo -e "[*] AI Mode: ${GREEN}--fast${NC} (Static bypasses only, free)"
        ;;
    "smart")
        SCAN_CMD+=(--smart)
        echo -e "[*] AI Mode: ${YELLOW}--smart${NC} (Static first, AI fallback)"
        ;;
    "thorough")
        SCAN_CMD+=(--thorough)
        echo -e "[*] AI Mode: ${RED}--thorough${NC} (Full AI assistance)"
        ;;
esac

if [[ "$NO_PAYLOAD_TEST" == "true" ]]; then
    SCAN_CMD+=(--no-payload-test)
fi

if [[ "$NO_WAF_BYPASS" == "true" ]]; then
    SCAN_CMD+=(--no-waf-bypass)
fi

# Add notification webhook
if [[ -n "$NOTIFY_WEBHOOK" ]]; then
    SCAN_CMD+=(--notify "$NOTIFY_WEBHOOK")
    echo -e "[*] Notifications: ${GREEN}enabled${NC}"
fi

# Add resume options
if [[ "$RESUME_SCAN" == "true" ]]; then
    SCAN_CMD+=(--resume)
    echo -e "[*] Resume: ${GREEN}enabled${NC}"
fi

if [[ "$NO_RESUME" == "true" ]]; then
    SCAN_CMD+=(--no-resume)
fi

echo ""

# Run the full scan pipeline
"${SCAN_CMD[@]}"
