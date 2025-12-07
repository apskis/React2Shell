# React2Shell Scanner Playbook

## Overview

Scanner suite for CVE-2025-55182 (React Server Components RCE).

**Version:** v2.20

**Framework Coverage:**
- Next.js (primary target)
- React
- React Server Components (RSC)
- React Router RSC
- Vite RSC Plugin (@vitejs/plugin-rsc)
- Parcel RSC Plugin (@parcel/rsc)
- RedwoodSDK (rwsdk)
- Waku

The scanner detects all vulnerable RSC frameworks identified by Wiz and other security researchers.

| File | Purpose |
|------|---------|
| `fast_scan.sh` | Main wrapper script - full attack surface recon with CVE correlation |
| `scan_program.sh` | 5-stage pipeline (subfinder → httpx → scanner → CVE correlate → reports) |
| `quick_check_proxy.py` | Fast triage scanner |
| `react_scanner_proxy.py` | Full detailed scanner with bandwidth optimization |
| `cve_correlator.py` | CVE correlation engine (queries NVD API) |
| `analyze_results.py` | Generate bug bounty reports |
| `safe_poc_validator.py` | Validate specific targets (see poc_playbook.md) |
| `setup_webshare_proxies.py` | Configure proxy settings |

---

## ⚠️ IMPORTANT: Proxy Setup (REQUIRED)

**Before running ANY scan, you MUST set your proxy credentials.**

All scripts use the `PROXY` environment variable to hide your VPS IP address.

### Step 1: Get Proxy Credentials
1. Go to [Webshare.io](https://proxy.webshare.io/)
2. Dashboard → Proxy List → Rotating Residential
3. Copy your **username** and **password**

### Step 2: Export PROXY Variable

**Add this to your `~/.bashrc` for persistence:**
```bash
# Add to ~/.bashrc
echo 'export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"' >> ~/.bashrc
source ~/.bashrc
```

**Or set it for the current session:**
```bash
export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"
```

### Step 3: Verify Proxy is Set
```bash
echo $PROXY
# Should output: http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80
```

**⚠️ IMPORTANT: Don't use `sudo` to run scans!**

The scripts don't require root privileges, and `sudo` doesn't preserve your `PROXY` environment variable. If you see "Proxy URL is required" when using `sudo`, run the script without it:

```bash
# ✅ Correct - run as normal user
./fast_scan.sh domains.txt scan-name

# ❌ Wrong - sudo doesn't preserve PROXY
sudo ./fast_scan.sh domains.txt scan-name
```

---

## NVD API Key Setup (Optional but Recommended)

For CVE correlation with live NVD database queries, you need an API key.

### Step 1: Get NVD API Key (Free)
1. Go to [NVD API Key Request](https://nvd.nist.gov/developers/request-an-api-key)
2. Fill out the form with your email
3. Check your email for the API key

### Step 2: Secure Storage

**Option A: Environment Variable (Recommended)**
```bash
# Add to ~/.bashrc (never commit this!)
echo 'export NVD_API_KEY="your-api-key-here"' >> ~/.bashrc
source ~/.bashrc
```

**Option B: .env File**
```bash
# Create .env file in project directory
echo 'NVD_API_KEY=your-api-key-here' > .env
chmod 600 .env  # Restrict permissions

# Add to .gitignore to prevent accidental commits
echo '.env' >> .gitignore
```

### Step 3: Verify Setup
```bash
echo $NVD_API_KEY
# Should show your API key

# Test with scanner
python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json --correlate-cves
```

### Benefits of NVD API Key
- **Without key**: Local CVE database only (React2Shell + common Next.js CVEs)
- **With key**: Live NVD queries for comprehensive CVE coverage
- **Rate limits**: 5 requests/30s without key, 50 requests/30s with key

---

## Quick Start

### Full Attack Surface Scan (Recommended)

```bash
# 1. Set your proxy (add to ~/.bashrc for persistence)
export PROXY="http://username:password@p.webshare.io:80"

# 2. Create domains file
echo "illumina.com" > domains.txt

# 3. Run full attack surface scan
# Default depth: 1 (x.example.com)
./fast_scan.sh domains.txt illumina-scan

# Or with custom depth (2 = x.y.example.com, 3 = x.y.z.example.com, etc.)
./fast_scan.sh domains.txt illumina-scan -d 2
```

This runs the complete pipeline with all traffic proxied through Webshare.

This runs the complete 5-stage pipeline:
1. **Subfinder** → Subdomain enumeration (via proxy)
2. **httpx** → Tech detection for React/Next.js (via proxy)
3. **Scanner** → CVE-2025-55182 detection (via proxy)
4. **CVE Correlate** → Map findings to known CVEs (NVD + local DB)
5. **Reports** → Bug bounty report generation

### Expected Output

```
╔═══════════════════════════════════════════════════════════════╗
║     Fast React2Shell Scanner v2.20 - CVE Correlation Mode     ║
╚═══════════════════════════════════════════════════════════════╝

[*] Mode: FULL SCAN
[*] Domains file: domains.txt
[*] Output prefix: mycompany
[*] CVE Correlation: enabled
[*] Auth Bypass Testing: enabled
[*] NVD API Key: configured
[!] Active APT exploitation ongoing (Dec 2025)

[1/5] Finding subdomains with Subfinder...
      ✓ Found 147 subdomains

[2/5] Detecting React/Next.js sites with httpx...
      ✓ Found 23 React/Next.js sites

[3/5] Scanning for CVE-2025-55182 (React2Shell)...
[+] Using rotating proxy endpoint
    http://****:****@p.webshare.io:80
[+] Auth bypass testing: enabled

[4/5] Correlating findings with CVE database...
      Using NVD API for live CVE lookups
      ✓ Correlated 5 CVEs with findings

[5/5] Generating bug bounty reports...
      ✓ Generated 3 reports

Summary:
  • Total subdomains:     147
  • React/Next.js sites:  23
  • Vulnerable sites:     3
  • Auth bypasses found:  2
  • Related CVEs:         5
```

---

## Re-scanning with Cached Results (NEW in v2.20)

After running a full scan, you can re-scan the same targets without repeating the expensive discovery phases (subfinder and httpx). This is useful when:

- You want to re-run the vulnerability scanner after updating the tool
- You want to scan with different options (e.g., enable/disable auth bypass)
- You want to generate fresh reports from the same targets
- You're debugging or testing scanner changes

### Using Cached React Endpoints (Most Common)

This skips both subfinder AND httpx, going straight to vulnerability scanning:

```bash
# Re-scan using cached React endpoints from a previous scan
./fast_scan.sh google-ai --use-react results/google-ai_react.txt

# Or with scan_program.sh directly
./scan_program.sh -n google-ai --use-react results/google-ai_react.txt
```

**What gets skipped:** Subfinder (subdomain enumeration) + httpx (tech detection)
**What still runs:** Vulnerability scanner, CVE correlator, Report generator

### Using Cached Subdomains

This skips subfinder but still runs httpx for fresh tech detection:

```bash
# Re-scan using cached subdomains
./fast_scan.sh google-ai --use-subs results/google-ai_subs.txt

# Or with scan_program.sh directly
./scan_program.sh -n google-ai --use-subs results/google-ai_subs.txt
```

**What gets skipped:** Subfinder only
**What still runs:** httpx, Vulnerability scanner, CVE correlator, Report generator

### Expected Output (Rescan Mode)

```
╔═══════════════════════════════════════════════════════════════╗
║     Fast React2Shell Scanner v2.20 - CVE Correlation Mode     ║
╚═══════════════════════════════════════════════════════════════╝

[*] Mode: RESCAN (using cached React endpoints)
[*] React file: results/google-ai_react.txt
[*] Output prefix: google-ai
[!] Active APT exploitation ongoing (Dec 2025)

[1/5] Finding subdomains with Subfinder...
      ⏭ Skipped (using cached React endpoints)

[2/5] Detecting React/Next.js sites with httpx...
      ✓ Using 23 cached React endpoints

[3/5] Scanning for CVE-2025-55182 (React2Shell)...
...
```

### Which Cached File to Use?

| File | When to Use |
|------|-------------|
| `{prefix}_react.txt` | **Most common** - You have React endpoints, just want to re-scan for vulnerabilities |
| `{prefix}_subs.txt` | You want fresh tech detection but skip subdomain enumeration |

---

## Prerequisites

### Complete Installation Guide

#### Step 1: Install Git
```bash
sudo apt update
sudo apt install git -y
git --version
```

#### Step 2: Install Python 3.8+ and pip
```bash
sudo apt install python3 python3-pip python3-venv -y
python3 --version
pip3 --version
```

#### Step 3: Install Latest Go Version
```bash
sudo rm -rf /usr/local/go
cd /tmp
wget https://go.dev/dl/go1.24.11.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.24.11.linux-amd64.tar.gz
rm go1.24.11.linux-amd64.tar.gz
```

#### Step 4: Update PATH for Go
```bash
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc
source ~/.bashrc
go version
```

#### Step 5: Install Go Tools
```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
subfinder -version
httpx -version
```

#### Step 6: Install jq
```bash
sudo apt install jq -y
jq --version
```

#### Step 7: Install screen
```bash
sudo apt install screen -y
screen -version
```

#### Step 8: Setup Environment
```bash
# Start screen session
screen -S react-scan

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Make scripts executable
chmod +x *.py *.sh

# Set proxy (REQUIRED)
export PROXY="http://username:password@p.webshare.io:80"
```

### Quick Verification
```bash
git --version          # git 2.x+
python3 --version      # Python 3.8+
go version             # go 1.24.11+
subfinder -version     # subfinder version
httpx -version         # httpx version
jq --version           # jq version
echo $PROXY            # Should show your proxy URL
```

---

## Setup

**IMPORTANT: Make scripts executable before first use:**
```bash
# Make all Python and shell scripts executable (run from project directory)
chmod +x *.py *.sh

# Verify scripts are executable
ls -l *.py *.sh | grep -E "^-rwx"
```

**Note:** This is also included in Step 8 above, but make sure it's done before running scans.

### 2. Update Repository (When Pulling Changes)

**Run these commands on your VPS every time you need to pull and update the branch:**
```bash
# Fetch latest changes from remote
git fetch origin

# Reset to match remote main branch (discards local changes)
git reset --hard origin/main

# Clean untracked files and directories
git clean -fd
```

**Warning:** `git reset --hard` will discard any local changes. Make sure you've committed or backed up any important local modifications before running this.

---

## Usage

### Full Attack Surface Recon (Recommended)

**Step 1: Set your proxy (add to ~/.bashrc for persistence)**
```bash
export PROXY="http://username:password@p.webshare.io:80"
```

**Step 2: Create domains file**
```bash
echo "illumina.com" > domains.txt
```

**Step 3: Run full attack surface scan**
```bash
./fast_scan.sh domains.txt illumina-scan
```

This runs the complete pipeline with all traffic proxied through Webshare:
- Subdomain enumeration (subfinder)
- Tech detection and filtering (httpx -tech-detect with jq)
  - Detects: Next.js, React, React Router RSC, Vite RSC plugin, Parcel RSC plugin, RedwoodSDK, Waku
- Vulnerability scanning (react_scanner_proxy.py)
  - Scans for vulnerable React 19.0.0-19.2.0 versions
  - Detects react-server-dom-webpack, react-server-dom-parcel, react-server-dom-turbopack
  - Identifies specific RSC frameworks in JS bundles
- Report generation (analyze_results.py)

### Direct Script Usage

#### scan_program.sh (5-stage pipeline)
```bash
# Full scan with CVE correlation
./scan_program.sh -n mycompany -d domains.txt -p "$PROXY" --correlate-cves

# Without CVE correlation
./scan_program.sh -n mycompany -d domains.txt -p "$PROXY" --no-correlate
```

#### quick_check_proxy.py (fast triage)
```bash
python3 quick_check_proxy.py -f targets.txt --proxy-url "$PROXY"
```

#### react_scanner_proxy.py (detailed scan)
```bash
# Default timeout (20 seconds - optimized for proxy use)
python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json

# Increase timeout for very slow networks (30 seconds)
python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json --timeout 30
```

#### analyze_results.py (generate reports)
```bash
python3 analyze_results.py -i results.json -o reports/ --confidence high
```

---

## Command Reference

### fast_scan.sh
```
Usage: ./fast_scan.sh DOMAINS_FILE OUTPUT_PREFIX [OPTIONS]
       ./fast_scan.sh OUTPUT_PREFIX --use-react FILE [OPTIONS]

Arguments:
  DOMAINS_FILE     Root domains file (one domain per line)
  OUTPUT_PREFIX    Prefix for output files (e.g., 'illumina-scan')

Cache/Resume Options (skip discovery stages):
  --use-subs FILE  Skip subfinder, use cached subdomains file
  --use-react FILE Skip subfinder+httpx, use cached React endpoints
                   (Most common for re-scanning with cached results)

Options:
  -p, --proxy URL  Rotating proxy URL (or set PROXY env var)
  -t, --threads N  Number of threads (default: 50)
  -o, --output DIR Output directory (default: results)
  -d, --depth N    Subdomain scanning depth (default: 1, max: 5)
                   1 = x.example.com
                   2 = x.y.example.com
                   3 = x.y.z.example.com
                   etc.
  -l, --log        Enable logging to file (saves all output for auditing)
  --ca-cert FILE   Custom CA certificate for internal/corporate domains
  --no-correlate   Disable CVE correlation (enabled by default)
  --no-auth-bypass Disable auth bypass testing (faster but may miss protected endpoints)

Environment Variables:
  PROXY            Proxy URL (e.g., http://user:pass@p.webshare.io:80)
                   Set this before running: export PROXY="..."
  NVD_API_KEY      NVD API key for enhanced CVE lookups (optional)

Examples:
  # Full scan with CVE correlation and auth bypass (default, recommended)
  export NVD_API_KEY="your-api-key"
  ./fast_scan.sh domains.txt scan-name

  # RE-SCAN using cached React endpoints (skip subfinder+httpx)
  ./fast_scan.sh scan-name --use-react results/scan-name_react.txt

  # RE-SCAN using cached subdomains (skip subfinder only)
  ./fast_scan.sh scan-name --use-subs results/scan-name_subs.txt

  # Scan without CVE correlation
  ./fast_scan.sh domains.txt scan-name --no-correlate

  # Faster scan without auth bypass testing
  ./fast_scan.sh domains.txt scan-name --no-auth-bypass

  # Depth 2 with CVE correlation
  ./fast_scan.sh domains.txt scan-name -d 2

  # Depth 3 with custom output
  ./fast_scan.sh domains.txt scan-name -d 3 -o ./scans

  # Enable logging to file
  ./fast_scan.sh domains.txt scan-name -l
  # Log saved to: results/scan-name_scan_20251206_143022.log

  # Scan internal domains with custom CA cert
  ./fast_scan.sh internal_domains.txt corp-scan -l --ca-cert /path/to/corporate-ca.pem

What it does:
  1. Checks dependencies (subfinder, httpx, jq, Python scripts)
  2. Runs scan_program.sh internally with PROXY env var
  3. Complete 5-stage pipeline:
     - subfinder → httpx -tech-detect → jq → scanner → CVE correlate → reports
  4. All traffic automatically proxied through PROXY environment variable
  5. CVE correlation enabled by default (uses NVD_API_KEY if available)
  6. Auth bypass testing enabled by default (tries bypasses on 400/401/403)
```

### scan_program.sh
```
Usage: ./scan_program.sh -n NAME -d DOMAINS [-p PROXY] [OPTIONS]
       ./scan_program.sh -n NAME --use-react FILE [-p PROXY] [OPTIONS]

Required:
  -n, --name NAME      Program/company name
  -d, --domains FILE   Root domains file (not required with --use-subs or --use-react)

Proxy (one required):
  -p, --proxy URL      Rotating proxy URL
  OR set PROXY env var

Cache/Resume Options (skip discovery stages):
  --use-subs FILE      Skip subfinder, use cached subdomains file
  --use-react FILE     Skip subfinder+httpx, use cached React endpoints
                       (Most common for re-scanning with cached results)

Options:
  -t, --threads NUM    Number of threads (default: 50)
  -o, --output DIR     Output directory (default: .)
  --depth N            Subdomain scanning depth (default: 1, max: 5)
                       1 = x.example.com, 2 = x.y.example.com, etc.
  -l, --log            Enable logging to file (auto-named based on scan)
  --ca-cert FILE       Custom CA certificate for internal domains
  --correlate-cves     Enable CVE correlation with NVD database
  --no-correlate       Disable CVE correlation
  --no-auth-bypass     Disable auth bypass testing (faster scans)

Environment Variables:
  NVD_API_KEY          NVD API key for live CVE lookups (optional)

Examples:
  # Full scan with CVE correlation and auth bypass (default)
  export NVD_API_KEY="your-api-key"
  ./scan_program.sh -n mycompany -d domains.txt -p "$PROXY" --correlate-cves

  # RE-SCAN using cached React endpoints (skip subfinder+httpx)
  ./scan_program.sh -n mycompany --use-react results/mycompany_react.txt

  # RE-SCAN using cached subdomains (skip subfinder only)
  ./scan_program.sh -n mycompany --use-subs results/mycompany_subs.txt

  # Scan without CVE correlation
  ./scan_program.sh -n mycompany -d domains.txt -p "$PROXY" --no-correlate

  # Faster scan without auth bypass testing
  ./scan_program.sh -n mycompany -d domains.txt -p "$PROXY" --no-auth-bypass
```

### react_scanner_proxy.py
```
-f, --file FILE      Targets file (required)
--proxy URL          Rotating proxy endpoint
--proxy-url URL      Alias for --proxy
-t, --threads NUM    Thread count (default: 5)
--timeout SEC        Request timeout in seconds (default: 20, optimized for proxy use)
--delay SEC          Delay between requests (default: 1.0)
-v, --verbose        Verbose output
-o, --output FILE    Output JSON file
--format FORMAT      json, csv, or txt
--log-file FILE      Log all output to file
--ca-cert FILE       Custom CA certificate bundle for internal domains
--verify-ssl         Enable SSL verification (default: disabled for scanning)

Bandwidth Optimization (v2.17):
--skip-internal      Skip internal domains (.test., .internal., etc.) - enabled by default
--no-skip-internal   Disable skipping internal domains (scan everything)
--no-cache           Disable response caching (not recommended)

CVE Correlation (v2.17):
--correlate-cves     Correlate findings with CVE database after scan
--nvd-api-key KEY    NVD API key for CVE lookups (or set NVD_API_KEY env var)

Auth Bypass Testing (NEW in v2.18):
--auth-bypass        Enable auth bypass testing on RSC endpoints (default: enabled)
--no-auth-bypass     Disable auth bypass testing (faster but may miss protected endpoints)

Auth bypass testing automatically tries 50+ bypass techniques when RSC endpoints return
400/401/403 status codes, including:
  - Path manipulation (trailing slash, null byte, double slash, encoding)
  - Header injection (X-Original-URL, X-Forwarded-For, Host override)
  - HTTP method variation (GET, PUT, PATCH, OPTIONS)
  - Content-Type variation
  - Next.js specific headers (Next-Action, RSC, Next-Router-State-Tree)
  - Alternative endpoint discovery

Examples:
  # Basic scan with auth bypass (default, recommended)
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json

  # Scan with CVE correlation (recommended)
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json --correlate-cves

  # Scan with NVD API for live CVE lookups
  export NVD_API_KEY="your-api-key"
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json --correlate-cves

  # Faster scan without auth bypass testing
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json --no-auth-bypass

  # Force scan internal domains (normally skipped)
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" --no-skip-internal -v -o results.json

  # Enable logging to file
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json --log-file scan.log
```

### cve_correlator.py (NEW in v2.17)
```
Standalone CVE correlation tool - can be run on existing scan results.

-i, --input FILE     Input JSON file from react_scanner_proxy.py (required)
-o, --output FILE    Output file for enriched results
--nvd                Query NVD API for additional CVEs
--api-key KEY        NVD API key (or set NVD_API_KEY env var)

Examples:
  # Correlate existing results with local CVE database
  python3 cve_correlator.py -i results.json -o results_enriched.json

  # Correlate with live NVD API queries
  export NVD_API_KEY="your-api-key"
  python3 cve_correlator.py -i results.json -o results_enriched.json --nvd
```

---

## Workflow

### Running Long Scans with Screen

```bash
# 1. Start screen session
screen -S react-scan

# 2. Activate environment
source venv/bin/activate

# 3. Set PROXY (if not in .bashrc)
export PROXY="http://username:password@p.webshare.io:80"

# 4. Create domains file
echo "target.com" > domains.txt

# 5. Run scan
./fast_scan.sh domains.txt target-scan

# 6. Detach from screen (scan continues in background)
# Press: Ctrl+A, then D

# 7. Reattach later
screen -r react-scan

# 8. View results
ls results/target-scan_*
```

### Pipeline Flow

```
domains.txt
    │
    ▼
[1] subfinder -proxy $PROXY
    │
    ▼
mycompany_subs.txt (subdomains)
    │
    ▼
[2] httpx -proxy $PROXY -tech-detect -json
    │
    ▼
mycompany_httpx.json (tech detection)
    │
    ▼
[3] jq filter for React/Next.js + RSC frameworks
    │  (Next.js, React, React Router RSC, Vite RSC, Parcel RSC, RedwoodSDK, Waku)
    │
    ▼
mycompany_react.txt (React/Next.js/RSC framework sites)
    │
    ▼
[4] react_scanner_proxy.py --proxy $PROXY
    │
    ▼
mycompany_results.json (vulnerability scan)
    │
    ▼
[5] cve_correlator.py (NVD API + local CVE database)
    │
    ▼
mycompany_cve_enriched.json (CVE-enriched results)
    │
    ▼
[6] analyze_results.py
    │
    ▼
mycompany_reports/ (bug bounty reports)
```

---

## Output Files

| File | Description |
|------|-------------|
| `{prefix}_subs.txt` | Discovered subdomains |
| `{prefix}_httpx.json` | Tech detection results (JSON) |
| `{prefix}_react.txt` | Filtered React/Next.js URLs |
| `{prefix}_results.json` | Vulnerability scan results |
| `{prefix}_cve_enriched.json` | CVE-enriched results (when correlation enabled) |
| `{prefix}_reports/` | Bug bounty report files |
| `{prefix}_scan_{timestamp}.log` | Scan log file (when `-l` flag is used) |

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `PROXY not set` | `export PROXY="http://user:pass@p.webshare.io:80"` |
| `PROXY not found when using sudo` | **Don't use sudo** - scripts don't need root privileges. If you must use sudo, use `sudo -E` to preserve environment: `sudo -E ./fast_scan.sh domains.txt scan-name` |
| `Timeout warnings` | **Normal behavior** - scanner continues with other targets. Default timeout is now 20 seconds (optimized for proxies). For very slow networks: `--timeout 30` |
| `SSL: WRONG_VERSION_NUMBER` | Target requires VPN/internal network access, or server is speaking HTTP on HTTPS port. See SSL troubleshooting below. |
| `CERTIFICATE_VERIFY_FAILED` | Use `--ca-cert /path/to/ca.pem` for internal domains with custom CA certificates |
| `subfinder not found` | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `httpx not found` | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `jq not found` | `sudo apt install jq -y` |
| `requests not found` | `pip3 install -r requirements.txt` |
| Proxy error | Verify credentials at webshare.io dashboard |
| Rate limited | Reduce threads: `-t 10` |
| No subdomains found | Check domains.txt format (one domain per line) |

### Common Issues

#### Issue: "Proxy URL is required" when using sudo

**Problem:** When you run scripts with `sudo`, it doesn't preserve your user's environment variables (like `PROXY`).

**Solutions (in order of preference):**

1. **Don't use sudo** (Recommended):
   ```bash
   # Scripts don't need root privileges - run as normal user
   ./fast_scan.sh domains.txt scan-name
   ```

2. **Use sudo -E to preserve environment:**
   ```bash
   sudo -E ./fast_scan.sh domains.txt scan-name
   ```

3. **Pass proxy as argument:**
   ```bash
   sudo ./fast_scan.sh domains.txt scan-name -p "http://user:pass@p.webshare.io:80"
   ```

4. **Set PROXY in root's environment (not recommended):**
   ```bash
   sudo su
   export PROXY="http://user:pass@p.webshare.io:80"
   ./fast_scan.sh domains.txt scan-name
   ```

#### Issue: Timeout warnings during scanning

**Problem:** You're seeing many `[WARN] Timeout (attempt X/3)` messages during scanning.

**Explanation:**
- **Timeouts are normal** - The scanner will continue with other targets even if some timeout
- Some hosts will timeout due to: dead hosts, firewalls, slow responses, or SSL/proxy issues
- The scanner retries 3 times per target before giving up
- **A full scan will still complete** - timeouts don't prevent scanning all targets

**Solutions:**

1. **Increase timeout for very slow networks:**
   ```bash
   # Default is now 20 seconds, increase to 30 for very slow networks
   python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" --timeout 30 -v -o results.json
   ```

2. **Reduce threads (if proxy is slow):**
   ```bash
   python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -t 5 -v -o results.json
   ```

3. **Increase delay between requests:**
   ```bash
   python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" --delay 2.0 -v -o results.json
   ```

**Note:** The default timeout is now 20 seconds (optimized for proxy use). The scanner will still complete a full scan even with timeouts - it just marks those targets as unreachable and continues.

#### Issue: SSL errors when scanning internal/corporate domains (NEW in v2.16)

**Problem:** You see errors like:
- `SSL: WRONG_VERSION_NUMBER`
- `CERTIFICATE_VERIFY_FAILED`
- `TLSV1_ALERT_INTERNAL_ERROR`

**Explanation:**
These errors typically occur when scanning internal corporate domains (e.g., `*.test.company.com`, `*.internal.corp.com`) that:
- Require VPN access
- Use internal CA certificates not in the default trust store
- Require client certificates (mutual TLS)
- Have misconfigured SSL (HTTP on HTTPS port)

**Solutions:**

1. **For internal domains requiring custom CA certificates:**
   ```bash
   # Use your company's CA certificate bundle
   ./fast_scan.sh internal_domains.txt corp-scan --ca-cert /path/to/corporate-ca.pem -l

   # Or with the Python scanner directly
   python3 react_scanner_proxy.py -f targets.txt --ca-cert /path/to/corporate-ca.pem --log-file audit.log
   ```

2. **For domains requiring VPN access:**
   - Connect to your corporate VPN first
   - Then run the scan normally

3. **For domains with invalid/self-signed certificates:**
   ```bash
   # SSL verification is disabled by default, but if you enabled it:
   # Remove --verify-ssl flag to skip certificate validation
   python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json
   ```

4. **To get the CA certificate from your IT team:**
   - Ask for the root CA certificate in PEM format
   - Common locations: `/etc/ssl/certs/`, `/usr/local/share/ca-certificates/`
   - Export from browser: Settings → Security → Certificates → Authorities → Export

**Note:** The scanner now provides specific guidance in the warning messages to help diagnose SSL issues.

---

## Auth Bypass Testing (NEW in v2.18)

The scanner now automatically tries authentication bypass techniques when RSC endpoints return 400, 401, or 403 status codes. This helps detect React RCE vulnerabilities that may be hidden behind authentication.

### How It Works

When the scanner encounters an RSC endpoint that returns:
- **401 Unauthorized** - Endpoint requires authentication
- **403 Forbidden** - Access is blocked
- **400 Bad Request** (without Flight protocol markers) - May indicate auth issues

It automatically tests 50+ bypass techniques including:

| Category | Techniques |
|----------|------------|
| **Path Manipulation** | Trailing slash, null byte (%00), double slash, encoding, case variation |
| **Header Injection** | X-Original-URL, X-Rewrite-URL, X-Forwarded-For, Host override |
| **HTTP Methods** | GET, PUT, PATCH, OPTIONS instead of POST |
| **Content-Type** | application/json, text/plain, application/xml, empty |
| **Next.js Headers** | Next-Action, RSC, Next-Router-State-Tree, Next-Router-Prefetch |
| **Alt Endpoints** | /api/__nextjs_action, /_rsc, /api/rsc, /api/invoke |

### Confidence Scoring

Auth bypass findings affect the vulnerability confidence score:

| Finding | Score Impact |
|---------|--------------|
| Auth bypass + Flight protocol confirmed | **+30** (CRITICAL) |
| Auth bypass found (no RSC markers) | **+15** |
| RSC endpoints protected by auth | **+5** |

### Usage

```bash
# Default: Auth bypass enabled (recommended)
python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json

# Disable auth bypass for faster scanning
python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json --no-auth-bypass
```

### Output

When auth bypasses are found, the scanner shows:

```
[INFO] Auth blocked (403) on /_next/rsc - trying bypasses...
[INFO] Testing 50 auth bypass techniques for /_next/rsc...
[✓] AUTH BYPASS + RSC: Path: Trailing slash - HTTP 200
[CRITICAL] Flight protocol confirmed on bypassed endpoint!
[AUTH BYPASS] Found 2 bypass(es) for /_next/rsc

Auth Bypass Testing:
  - Total bypass attempts: 150
  - Successful bypasses: 2
  - Targets with bypasses found: 1
  - Targets with RSC via bypass: 1
```

### When to Disable

Use `--no-auth-bypass` when:
- You need faster scans and don't care about auth-protected endpoints
- The target doesn't use authentication
- You're doing initial triage and want quick results

---

## PoC Testing

For proof-of-concept testing on vulnerable targets, see **[poc_playbook.md](poc_playbook.md)**.
