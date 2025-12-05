# React2Shell Scanner Playbook

## Overview

Scanner suite for CVE-2025-55182 (React Server Components RCE).

**Version:** v2.9

| File | Purpose |
|------|---------|
| `fast_scan.sh` | Main wrapper script - full attack surface recon |
| `scan_program.sh` | 4-stage pipeline (subfinder → httpx → scanner → reports) |
| `quick_check_proxy.py` | Fast triage scanner |
| `react_scanner_proxy.py` | Full detailed scanner |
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

---

## Quick Start

### Full Attack Surface Scan (Recommended)

```bash
# 1. Set your proxy (if not in .bashrc)
export PROXY="http://username:password@p.webshare.io:80"

# 2. Create domains file
echo "example.com" > domains.txt

# 3. Run full scan
./fast_scan.sh domains.txt mycompany
```

This runs the complete 4-stage pipeline:
1. **Subfinder** → Subdomain enumeration (via proxy)
2. **httpx** → Tech detection for React/Next.js (via proxy)
3. **Scanner** → CVE-2025-55182 detection (via proxy)
4. **Reports** → Bug bounty report generation

### Expected Output

```
╔═══════════════════════════════════════════════════════════════╗
║        Fast React2Shell Scanner - Tech Detection Mode         ║
╚═══════════════════════════════════════════════════════════════╝

[*] Domains file: domains.txt
[*] Output prefix: mycompany
[!] Active APT exploitation ongoing (Dec 2025)

[1/4] Finding subdomains with Subfinder...
      ✓ Found 147 subdomains

[2/4] Detecting React/Next.js sites with httpx...
      ✓ Found 23 React/Next.js sites

[3/4] Scanning for CVE-2025-55182 (React2Shell)...
[+] Using rotating proxy endpoint
    http://****:****@p.webshare.io:80

[4/4] Generating bug bounty reports...
      ✓ Generated 3 reports

Summary:
  • Total subdomains:     147
  • React/Next.js sites:  23
  • Vulnerable sites:     3
```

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

## Usage

### Full Attack Surface Recon (Recommended)

```bash
# Set proxy first
export PROXY="http://username:password@p.webshare.io:80"

# Run full scan
./fast_scan.sh domains.txt output-prefix

# With custom options
./fast_scan.sh domains.txt output-prefix -t 100 -o ./results
```

### Direct Script Usage

#### scan_program.sh (4-stage pipeline)
```bash
./scan_program.sh -n mycompany -d domains.txt -p "$PROXY"
```

#### quick_check_proxy.py (fast triage)
```bash
python3 quick_check_proxy.py -f targets.txt --proxy-url "$PROXY"
```

#### react_scanner_proxy.py (detailed scan)
```bash
python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json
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

Arguments:
  DOMAINS_FILE     Root domains file (one domain per line)
  OUTPUT_PREFIX    Prefix for output files (e.g., 'google-ai')

Options:
  -p, --proxy URL  Rotating proxy URL (or set PROXY env var)
  -t, --threads N  Number of threads (default: 50)
  -o, --output DIR Output directory (default: results)
  -h, --help       Show help
```

### scan_program.sh
```
Usage: ./scan_program.sh -n NAME -d DOMAINS [-p PROXY] [OPTIONS]

Required:
  -n, --name NAME      Program/company name
  -d, --domains FILE   Root domains file

Proxy (one required):
  -p, --proxy URL      Rotating proxy URL
  OR set PROXY env var

Options:
  -t, --threads NUM    Number of threads (default: 50)
  -o, --output DIR     Output directory (default: .)
```

### react_scanner_proxy.py
```
-f, --file FILE      Targets file (required)
--proxy URL          Rotating proxy endpoint
--proxy-url URL      Alias for --proxy
-t, --threads NUM    Thread count (default: 5)
--timeout SEC        Request timeout (default: 10)
--delay SEC          Delay between requests (default: 1.0)
-v, --verbose        Verbose output
-o, --output FILE    Output JSON file
--format FORMAT      json, csv, or txt
```

---

## Workflow

### Running Long Scans with Screen

```bash
# 1. Start screen session
screen -S react-scan

# 2. Activate environment
source venv/bin/activate
export PROXY="http://username:password@p.webshare.io:80"

# 3. Create domains file
nano domains.txt

# 4. Run scan
./fast_scan.sh domains.txt mycompany

# 5. Detach from screen (scan continues in background)
# Press: Ctrl+A, then D

# 6. Reattach later
screen -r react-scan

# 7. View results
ls results/mycompany_*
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
[3] jq 'select(.tech | contains("React"))'
    │
    ▼
mycompany_react.txt (React/Next.js sites only)
    │
    ▼
[4] react_scanner_proxy.py --proxy $PROXY
    │
    ▼
mycompany_results.json (vulnerability scan)
    │
    ▼
[5] analyze_results.py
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
| `{prefix}_reports/` | Bug bounty report files |

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `PROXY not set` | `export PROXY="http://user:pass@p.webshare.io:80"` |
| `subfinder not found` | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `httpx not found` | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `jq not found` | `sudo apt install jq -y` |
| `requests not found` | `pip3 install -r requirements.txt` |
| Proxy error | Verify credentials at webshare.io dashboard |
| Rate limited | Reduce threads: `-t 10` |
| No subdomains found | Check domains.txt format (one domain per line) |

---

## PoC Testing

For proof-of-concept testing on vulnerable targets, see **[poc_playbook.md](poc_playbook.md)**.
