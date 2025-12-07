# React2Shell Scanner Playbook

**Version:** v2.21

Scanner suite for CVE-2025-55182 (React Server Components RCE). Detects vulnerable RSC frameworks: Next.js, React, React Router RSC, Vite RSC, Parcel RSC, RedwoodSDK, Waku.

---

## Quick Start

### 1. VPS Setup

**Install dependencies:**
```bash
# Update system
sudo apt update

# Install Git
sudo apt install git -y

# Install Python 3.8+ and pip
sudo apt install python3 python3-pip python3-venv -y

# Install Go 1.24.11
sudo rm -rf /usr/local/go
cd /tmp
wget https://go.dev/dl/go1.24.11.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.24.11.linux-amd64.tar.gz
rm go1.24.11.linux-amd64.tar.gz

# Update PATH
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc
source ~/.bashrc

# Install Go tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Install jq
sudo apt install jq -y

# Install screen (for long scans)
sudo apt install screen -y
```

**Setup project:**
```bash
# Clone repository (if not already done)
git clone <your-repo-url>
cd React2Shell

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Make scripts executable
chmod +x *.py *.sh
```

**Update repository (when pulling changes):**
```bash
git fetch origin
git reset --hard origin/main
git clean -fd
```

---

### 2. API Setup

#### Proxy Setup (REQUIRED)

**Get credentials from [Webshare.io](https://proxy.webshare.io/):**
1. Dashboard → Proxy List → Rotating Residential
2. Copy username and password

**Set PROXY environment variable:**
```bash
# Add to ~/.bashrc for persistence
echo 'export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"' >> ~/.bashrc
source ~/.bashrc

# Or set for current session
export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"

# Verify
echo $PROXY
```

**⚠️ IMPORTANT:** 
- Don't use `sudo` - scripts don't need root privileges
- `sudo` doesn't preserve environment variables (PROXY won't work)

#### NVD API Key (Optional but Recommended)

**Get free API key:**
1. Go to [NVD API Key Request](https://nvd.nist.gov/developers/request-an-api-key)
2. Fill form with your email
3. Check email for API key

**Set NVD_API_KEY:**
```bash
# Add to ~/.bashrc
echo 'export NVD_API_KEY="your-api-key-here"' >> ~/.bashrc
source ~/.bashrc

# Verify
echo $NVD_API_KEY
```

**Benefits:**
- **Without key**: Local CVE database only (React2Shell + common Next.js CVEs)
- **With key**: Live NVD queries for comprehensive CVE coverage
- **Rate limits**: 5 requests/30s without key, 50 requests/30s with key

---

### 3. Running Scans

#### Full Attack Surface Scan

```bash
# 1. Start screen session (keeps scan running after disconnecting)
screen -S program-scan

# 2. Activate environment
source venv/bin/activate

# 3. Create domains file
echo "target.com" > domains.txt

# 4. Run full scan (creates scan-name-scan/ folder)
./fast_scan.sh domains.txt scan-name

# With custom depth (2 = x.y.example.com, 3 = x.y.z.example.com, etc.)
./fast_scan.sh domains.txt scan-name -d 2

# 5. Detach from screen: Press Ctrl+A, then D
#    (Scan continues running in background)

# 6. Reattach later
screen -r react-scan

# 7. View results (all files in dedicated folder)
ls scan-name-scan/
```

**Output Structure:**
Each scan creates a dedicated folder: `{program-name}-scan/`
This allows organizing multiple bug bounty programs in a single repository.

**Note:** PROXY should already be set in `~/.bashrc` (see API Setup section). If not, set it before running the scan: `export PROXY="http://username:password@p.webshare.io:80"`

**Screen commands:**
- `screen -S name` - Create new session
- `Ctrl+A, then D` - Detach from session
- `screen -r name` - Reattach to session
- `screen -ls` - List all sessions

**Pipeline stages:**
1. **Subfinder** → Subdomain enumeration
2. **httpx** → Tech detection for React/Next.js
3. **Scanner** → CVE-2025-55182 detection
4. **CVE Correlate** → Map findings to known CVEs
5. **Reports** → Bug bounty report generation

#### Re-scanning with Cached Results

Skip expensive discovery phases using cached results:

```bash
# Re-scan using cached React endpoints (auto-detects file in scan folder)
./fast_scan.sh scan-name --use-react -o scan-name-scan

# Re-scan with explicit file path
./fast_scan.sh scan-name --use-react scan-name-scan/scan-name_react.txt -o scan-name-scan

# Re-scan using cached subdomains (skips subfinder only)
./fast_scan.sh scan-name --use-subs -o scan-name-scan
```

**Options:**
- `--use-react [FILE]`: Skips subfinder AND httpx (most common)
- `--use-subs [FILE]`: Skips subfinder only (still runs httpx)
- `-o FOLDER`: Specify the scan folder for rescans

**Auto-detection:** When FILE is omitted, the system looks for these files:

| Option | Auto-detects file |
|--------|-------------------|
| `--use-react` | `{folder}/{program}_react.txt` |
| `--use-subs` | `{folder}/{program}_subs.txt` |

**Example:** `./fast_scan.sh google-ai --use-react -o google-ai-scan` looks for `google-ai-scan/google-ai_react.txt`

**Still runs:** Vulnerability scanner, CVE correlator, Report generator

#### Running Parallel Scans

The folder-based organization allows running multiple scans simultaneously on the same VPS. Each program has its own isolated folder, so there are no file conflicts.

**Start multiple scans in separate screen sessions:**

```bash
# Terminal 1: Start first scan
screen -S google-scan
source venv/bin/activate
./fast_scan.sh google_domains.txt google-ai -t 20
# Detach: Ctrl+A, D

# Terminal 2: Start second scan
screen -S meta-scan
source venv/bin/activate
./fast_scan.sh meta_domains.txt meta-bb -t 20
# Detach: Ctrl+A, D

# Terminal 3: Start third scan
screen -S microsoft-scan
source venv/bin/activate
./fast_scan.sh microsoft_domains.txt microsoft-bb -t 20
# Detach: Ctrl+A, D
```

**Monitor all sessions:**
```bash
screen -ls              # List all running screens
screen -r google-scan   # Attach to specific scan
```

**Resource considerations:**

| Factor | Recommendation |
|--------|----------------|
| Proxy bandwidth | Most limiting factor - check your plan's concurrent connection limit |
| CPU/Memory | 2-3 parallel scans fine on 2+ core VPS |
| Threads | Reduce per-scan threads when running parallel: `-t 20` instead of `-t 50` |
| Disk space | Each scan ~10-50MB depending on target size |

**Resulting folder structure:**
```
├── google-ai-scan/
├── meta-bb-scan/
└── microsoft-bb-scan/
```

#### Common Options

```bash
# Custom depth
./fast_scan.sh domains.txt scan-name -d 2

# Disable CVE correlation (faster)
./fast_scan.sh domains.txt scan-name --no-correlate

# Disable auth bypass testing (faster)
./fast_scan.sh domains.txt scan-name --no-auth-bypass

# Custom output folder (default: scan-name-scan/)
./fast_scan.sh domains.txt scan-name -o custom-folder

# Enable logging
./fast_scan.sh domains.txt scan-name -l

# Custom CA cert for internal domains
./fast_scan.sh domains.txt scan-name --ca-cert /path/to/ca.pem
```

#### Expected Output

```
╔═══════════════════════════════════════════════════════════════╗
║     Fast React2Shell Scanner v2.21 - CVE Correlation Mode     ║
╚═══════════════════════════════════════════════════════════════╝

[*] Mode: FULL SCAN
[*] Domains file: domains.txt
[*] Program name: scan-name
[*] Output folder: scan-name-scan/
[*] CVE Correlation: enabled
[*] Auth Bypass Testing: enabled
[*] NVD API Key: configured

[1/5] Finding subdomains with Subfinder...
      ✓ Found 147 subdomains

[2/5] Detecting React/Next.js sites with httpx...
      ✓ Found 23 React/Next.js sites

[3/5] Scanning for CVE-2025-55182 (React2Shell)...
      ✓ Scanned 23 targets

[4/5] Correlating findings with CVE database...
      ✓ Correlated 5 CVEs with findings

[5/5] Generating bug bounty reports...
      ✓ Generated 3 reports

Summary:
  • Total subdomains:     147
  • React/Next.js sites:  23
  • Vulnerable sites:     3
  • Related CVEs:         5
```

#### Interpreting CVE Correlation Output

The CVE summary shows verification status for each entry:

| Status | Meaning |
|--------|---------|
| `[NVD✓]` | Real CVE verified in NVD - worth researching |
| `[HYPO]` | Hypothetical attack vector - theoretical |
| `[CWE]` | Weakness class, not a specific CVE |

The **relevance breakdown** shows how well findings match CVE indicators:

| Relevance | Meaning | Action |
|-----------|---------|--------|
| **Strong (66%+)** | Multiple indicators match | Prioritize - likely vulnerable |
| **Partial (33-66%)** | Some indicators match | Worth reviewing |
| **Weak (<33%)** | Minimal match | Likely noise - deprioritize |

**Example output:**
```
CVE Sources:
  - Local database matches: 3 CVEs, 2 CWEs
  - NVD API: not queried (use --nvd with API key for live lookup)

  Legend: [NVD✓]=verified in NVD, [HYPO]=hypothetical, [CWE]=weakness class

Top CVEs by Severity:
  [CRITICAL] CVE-2025-55182 [HYPO] - 23 target(s)
  [HIGH] CVE-2024-34350 [NVD✓] - 23 target(s)

RELEVANCE BREAKDOWN (do findings match CVE indicators?)
============================================================

  CVE-2025-55182 (CRITICAL):
    Required indicators: ['rsc_endpoints', 'server_actions', 'flight_protocol']
    Breakdown: 1 strong (66%+), 0 partial (33-66%), 22 weak (<33%)
    Top matches:
      66.7% [MEDIUM] - matched: ['server_actions', 'rsc_endpoints']
             https://app.example.com
```

**Key insight:** In this example, only 1 of 23 targets has a strong match. The other 22 are weak matches (only 1 indicator) and likely not worth pursuing for that specific CVE.

---

## Additional Options

### Direct Script Usage

#### scan_program.sh (5-stage pipeline)
```bash
./scan_program.sh -n mycompany -d domains.txt -p "$PROXY" --correlate-cves
```

#### react_scanner_proxy.py (detailed scan)
```bash
python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json
```

#### quick_check_proxy.py (fast triage)
```bash
python3 quick_check_proxy.py -f targets.txt --proxy-url "$PROXY"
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
       ./fast_scan.sh OUTPUT_PREFIX --use-react FILE -o SCAN_FOLDER [OPTIONS]

Arguments:
  DOMAINS_FILE     Root domains file (one domain per line)
  OUTPUT_PREFIX    Program/target name (e.g., 'scan-name')
                   Creates folder: OUTPUT_PREFIX-scan/

Output Structure:
  Each scan creates a dedicated folder: {OUTPUT_PREFIX}-scan/
  All output files are stored inside this folder.

Cache/Resume Options:
  --use-subs [FILE]  Skip subfinder, use cached subdomains file
                     (Auto-detects from scan folder if FILE omitted)
  --use-react [FILE] Skip subfinder+httpx, use cached React endpoints
                     (Auto-detects from scan folder if FILE omitted)

  TIP: Use -o to specify which program's folder to use for rescans

Options:
  -p, --proxy URL  Rotating proxy URL (or set PROXY env var)
  -t, --threads N  Number of threads (default: 50)
  -o, --output DIR Output directory (default: OUTPUT_PREFIX-scan)
  -d, --depth N    Subdomain scanning depth (default: 1, max: 5)
  -l, --log        Enable logging to file
  --ca-cert FILE   Custom CA certificate for internal domains
  --no-correlate   Disable CVE correlation (enabled by default)
  --no-auth-bypass Disable auth bypass testing (enabled by default)

Environment Variables:
  PROXY            Proxy URL (required)
  NVD_API_KEY      NVD API key for enhanced CVE lookups (optional)
```

### scan_program.sh

```
Usage: ./scan_program.sh -n NAME -d DOMAINS [-p PROXY] [OPTIONS]
       ./scan_program.sh -n NAME --use-react FILE -o SCAN_FOLDER [-p PROXY] [OPTIONS]

Required:
  -n, --name NAME      Program/company name
  -d, --domains FILE   Root domains file

Output Structure:
  Each scan creates a dedicated folder: {PROGRAM_NAME}-scan/
  All output files are stored inside this folder.

Proxy:
  -p, --proxy URL      Rotating proxy URL (or set PROXY env var)

Cache/Resume Options:
  --use-subs [FILE]    Skip subfinder, use cached subdomains file
                       (Auto-detects from scan folder if FILE omitted)
  --use-react [FILE]   Skip subfinder+httpx, use cached React endpoints
                       (Auto-detects from scan folder if FILE omitted)

  TIP: Use -o to specify which program's folder to use for rescans

Options:
  -t, --threads NUM    Number of threads (default: 50)
  -o, --output DIR     Output directory (default: {PROGRAM_NAME}-scan)
  --depth N            Subdomain scanning depth (default: 1, max: 5)
  -l, --log            Enable logging to file
  --ca-cert FILE       Custom CA certificate for internal domains
  --correlate-cves     Enable CVE correlation with NVD database
  --no-correlate       Disable CVE correlation
  --no-auth-bypass     Disable auth bypass testing
```

---

## Output Files

All files are stored in the scan folder: `{program}-scan/`

| File | Description |
|------|-------------|
| `{program}-scan/{program}_subs.txt` | Discovered subdomains |
| `{program}-scan/{program}_httpx.json` | Tech detection results (JSON) |
| `{program}-scan/{program}_react.txt` | Filtered React/Next.js URLs |
| `{program}-scan/{program}_results.json` | Vulnerability scan results |
| `{program}-scan/{program}_cve_enriched.json` | CVE-enriched results (when correlation enabled) |
| `{program}-scan/{program}_reports/` | Bug bounty report files |
| `{program}-scan/{program}_scan_{timestamp}.log` | Scan log file (when `-l` flag is used) |

**Example structure for `google-ai`:**
```
google-ai-scan/
├── google-ai_subs.txt
├── google-ai_httpx.json
├── google-ai_react.txt
├── google-ai_results.json
├── google-ai_cve_enriched.json
├── google-ai_reports/
└── google-ai_scan_20251207_143022.log
```

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `PROXY not set` | `export PROXY="http://user:pass@p.webshare.io:80"` |
| `PROXY not found when using sudo` | **Don't use sudo** - run as normal user |
| `client_connect_forbidden_host` | Proxy-level block - try direct connection or different provider |
| `Timeout warnings` | Normal behavior - scanner continues with other targets |
| `SSL: WRONG_VERSION_NUMBER` | Target requires VPN/internal network access |
| `CERTIFICATE_VERIFY_FAILED` | Use `--ca-cert /path/to/ca.pem` for internal domains |
| `subfinder not found` | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `httpx not found` | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `jq not found` | `sudo apt install jq -y` |
| `requests not found` | `pip3 install -r requirements.txt` |

### Common Issues

#### "Proxy URL is required" when using sudo

**Solution:** Don't use sudo. Scripts don't need root privileges. If you must use sudo:
```bash
sudo -E ./fast_scan.sh domains.txt scan-name  # -E preserves environment
```

#### Timeout warnings during scanning

**Explanation:** Timeouts are normal. Scanner continues with other targets and retries 3 times per target.

**Solutions:**
- Increase timeout: `python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" --timeout 30 -v -o results.json`
- Reduce threads: `python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -t 5 -v -o results.json`

#### SSL errors on internal/corporate domains

**Solutions:**
1. Use custom CA cert: `./fast_scan.sh domains.txt scan-name --ca-cert /path/to/corporate-ca.pem`
2. Connect to VPN first, then run scan normally
3. SSL verification is disabled by default for scanning

---

## Auth Bypass Testing

The scanner automatically tries 50+ authentication bypass techniques when RSC endpoints return 400, 401, or 403 status codes.

**Techniques include:**
- Path manipulation (trailing slash, null byte, double slash, encoding)
- Header injection (X-Original-URL, X-Forwarded-For, Host override)
- HTTP method variation (GET, PUT, PATCH, OPTIONS)
- Content-Type variation
- Next.js specific headers
- Alternative endpoint discovery

**Confidence scoring:**
- Auth bypass + Flight protocol confirmed: **+30** (CRITICAL)
- Auth bypass found (no RSC markers): **+15**
- RSC endpoints protected by auth: **+5**

**Usage:**
```bash
# Enabled by default (recommended)
./fast_scan.sh domains.txt scan-name

# Disable for faster scanning
./fast_scan.sh domains.txt scan-name --no-auth-bypass
```

---

## PoC Testing

For proof-of-concept testing on vulnerable targets, see **[poc_playbook.md](poc_playbook.md)**.

---

## Pipeline Flow

```
domains.txt
    │
    ▼
[1] subfinder -proxy $PROXY
    │
    ▼
{program}-scan/{program}_subs.txt (subdomains)
    │
    ▼
[2] httpx -proxy $PROXY -tech-detect -json
    │
    ▼
{program}-scan/{program}_httpx.json (tech detection)
    │
    ▼
[3] jq filter for React/Next.js + RSC frameworks
    │
    ▼
{program}-scan/{program}_react.txt (React/Next.js/RSC framework sites)
    │
    ▼
[4] react_scanner_proxy.py --proxy $PROXY
    │
    ▼
{program}-scan/{program}_results.json (vulnerability scan)
    │
    ▼
[5] cve_correlator.py (NVD API + local CVE database)
    │
    ▼
{program}-scan/{program}_cve_enriched.json (CVE-enriched results)
    │
    ▼
[6] analyze_results.py
    │
    ▼
{program}-scan/{program}_reports/ (bug bounty reports)
```
