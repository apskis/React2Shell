# React2Shell Scanner

**Version:** v2.27.1 | **Updated:** December 2025

Comprehensive scanner for CVE-2025-55182 (React Server Components RCE). Includes active RCE payload testing, OS fingerprinting, WAF bypass, callback verification, automatic NVD CVE correlation, and proxy IP tracking.

## Getting Started

**What is this?** A security scanner that finds React Server Components RCE vulnerabilities (CVE-2025-55182) in web applications.

**What do I need?**
- A Linux VPS (Ubuntu/Debian)
- A proxy service account ([Webshare.io](https://proxy.webshare.io/))
- 15-30 minutes for setup

**How long does setup take?**
- **First-time setup:** 15-30 minutes
- **Running a scan:** 10 minutes to several hours (depends on number of targets)

## Table of Contents

1. [Features](#features)
2. [Prerequisites](#prerequisites)
3. [Installation & Setup](#installation--setup)
4. [Quick Start](#quick-start)
5. [Running Scans](#running-scans)
6. [Results & Reporting](#results--reporting)
7. [Troubleshooting](#troubleshooting)
8. [Advanced Options](#advanced-options)
9. [Command Reference](#command-reference)
10. [References](#references)

---

## Features

- **Aggressive RCE Payload Testing** - Multiple payload variants (Assetnote, lachlan2k POCs, PowerShell)
- **OS Fingerprinting** - Auto-detects Windows/Linux, uses appropriate payloads
- **WAF Bypass** - 128KB junk data prepending to evade inspection
- **Stop-on-RCE** - Scanning stops immediately when RCE confirmed
- **Callback Verification** - Webhook support for definitive proof
- **NVD CVE Correlation** - Automatic search for related CVEs in National Vulnerability Database
- **Reproduction Steps** - Full instructions with manual verification process for bug bounty programs
- **Subdomain Discovery** - Integrated subfinder and httpx for attack surface mapping
- **Proxy IP Tracking** - Captures exit node IP used for each vulnerability detection
- **AI-Enhanced Reports** - Optional Claude AI integration for professional bug bounty reports

---

## Prerequisites

**Required:**
- Linux VPS (Ubuntu/Debian recommended) with SSH access
- Proxy service account - [Webshare.io](https://proxy.webshare.io/) (REQUIRED)
- Basic command-line knowledge

**Optional:**
- NVD API key - [Request here](https://nvd.nist.gov/developers/request-an-api-key) (for enhanced CVE correlation)
- Webhook.site URL - [Get one here](https://webhook.site) (for RCE verification)
- Anthropic API key - [Get here](https://console.anthropic.com/) (for AI-enhanced reports)

---

## Installation & Setup

Follow these steps in order on your VPS.

### Step 1: Connect to Your VPS

```bash
ssh root@your-vps-ip
# OR if using a non-root user:
ssh username@your-vps-ip
```

### Step 2: Update System Packages

```bash
sudo apt update
sudo apt upgrade -y
```

### Step 3: Install Python and Git

```bash
sudo apt install python3 python3-pip python3-venv git -y
python3 --version  # Should show Python 3.8 or higher
```

### Step 4: Install Go Programming Language

```bash
cd /tmp
wget https://go.dev/dl/go1.24.11.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.24.11.linux-amd64.tar.gz
rm go1.24.11.linux-amd64.tar.gz

# Add Go to PATH
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc
source ~/.bashrc

# Verify
go version
```

### Step 5: Install Go Tools

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Verify
subfinder -version
httpx -version
```

**Note:** If you see "command not found", add Go bin to PATH:
```bash
echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc && source ~/.bashrc
```

### Step 6: Install Additional Utilities

```bash
sudo apt install jq screen -y
```

### Step 7: Clone React2Shell Repository

```bash
cd ~
git clone https://github.com/apskis/React2Shell.git
cd React2Shell
```

### Step 8: Create Python Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
```

Your prompt should now show `(venv)` at the beginning.

**Important:** You must activate the virtual environment every time you open a new terminal:
```bash
cd ~/React2Shell
source venv/bin/activate
```

### Step 9: Install Python Dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 10: Make Scripts Executable

```bash
chmod +x scripts/*.sh
```

### Step 11: Configure Screen (Recommended)

```bash
cat > ~/.screenrc << 'EOF'
defscrollback 10000
autodetach on
vbell off
EOF
```

**Screen commands:**
- Start session: `screen -S scan-session`
- List sessions: `screen -ls`
- Reattach: `screen -r scan-session`
- Detach: Press `Ctrl+A`, then `D`

### Step 12: Configure Proxy (REQUIRED)

**Get your proxy credentials from Webshare.io:**
1. Go to [Webshare.io](https://proxy.webshare.io/) and sign up/login
2. Navigate to **Dashboard** → **Proxy List** → **Rotating Residential**
3. Copy your username and password

**Set the proxy:**
```bash
export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"
```

**Make it persistent:**
```bash
echo 'export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"' >> ~/.bashrc
source ~/.bashrc
```

**Verify:**
```bash
echo $PROXY
```

### Step 13: Configure Optional API Keys

**NVD API Key (Optional - for enhanced CVE correlation):**
```bash
export NVD_API_KEY="your-api-key-here"
echo 'export NVD_API_KEY="your-api-key-here"' >> ~/.bashrc
```

**Callback URL (Optional - for RCE verification):**
1. Open [webhook.site](https://webhook.site) in your browser
2. Copy the unique URL shown
3. Set it:
```bash
export CALLBACK_URL="https://webhook.site/YOUR-ID"
echo 'export CALLBACK_URL="https://webhook.site/YOUR-ID"' >> ~/.bashrc
```

**Anthropic API Key (Optional - for AI-enhanced reports):**
```bash
export ANTHROPIC_API_KEY="sk-ant-api03-your-key-here"
echo 'export ANTHROPIC_API_KEY="sk-ant-api03-your-key-here"' >> ~/.bashrc

# Install AI dependency
pip install anthropic>=0.39.0
```

---

## Quick Start

### Step 1: Start Screen Session

```bash
screen -S scan-session
```

### Step 2: Navigate to Project

```bash
cd ~/React2Shell
source venv/bin/activate
```

### Step 3: Verify Environment Variables

```bash
echo $PROXY  # Must show your proxy URL
echo $CALLBACK_URL  # Optional
echo $NVD_API_KEY  # Optional
```

### Step 4: Create Target File

```bash
# Single target
echo "target.com" > domains.txt

# OR multiple targets
cat > domains.txt << EOF
target1.com
target2.com
target3.com
EOF
```

### Step 5: Run Your First Scan

```bash
./scripts/fast_scan.sh domains.txt my-scan
```

**What happens:**
1. Subdomain discovery (subfinder)
2. Tech detection (httpx) - finds React/Next.js sites
3. Vulnerability scanning - tests for CVE-2025-55182
4. CVE correlation - maps findings to known CVEs
5. Report generation - creates bug bounty reports

**Expected time:**
- Small scan (1-10 domains): 10-30 minutes
- Medium scan (10-100 domains): 30 minutes - 2 hours
- Large scan (100+ domains): 2+ hours

### Step 6: Monitor the Scan

Watch the output for progress. If RCE is confirmed, you'll see:
```
[!!! RCE CONFIRMED !!!] https://target.com
```

### Step 7: Detach from Screen

Press `Ctrl+A`, then `D` to detach. The scan continues running.

### Step 8: Reattach to Check Progress

```bash
screen -r scan-session
```

### Step 9: Check Results

After scan completes:
```bash
cd my-scan-scan/

# View RCE confirmed targets
cat my-scan_results.json | jq '.[] | select(.rce_confirmed == true)'

# View all results
cat my-scan_results.json | jq '.'

# Check reports
ls -la my-scan_reports/
```

---

## Running Scans

### Basic Scan Workflow

1. **Start screen session:**
   ```bash
   screen -S scan-session
   ```

2. **Navigate and activate:**
   ```bash
   cd ~/React2Shell
   source venv/bin/activate
   ```

3. **Verify proxy is set:**
   ```bash
   echo $PROXY
   ```

4. **Create target file:**
   ```bash
   echo "target.com" > domains.txt
   ```

5. **Run scan:**
   ```bash
   ./scripts/fast_scan.sh domains.txt program-name
   ```

6. **Detach from screen:** Press `Ctrl+A`, then `D`

7. **Reattach later:** `screen -r scan-session`

### Scan Output Files

All files are saved in `{program-name}-scan/` folder:

- `{program}_subs.txt` - Discovered subdomains
- `{program}_httpx.json` - Tech detection results
- `{program}_react.txt` - Filtered React/Next.js URLs
- `{program}_results.json` - Main scan results with RCE confirmation
- `{program}_cve_enriched.json` - CVE-enriched results
- `{program}_reports/` - Bug bounty reports folder

### Viewing Results

```bash
# View only RCE confirmed targets
cat program-name-scan/program-name_results.json | jq '.[] | select(.rce_confirmed == true)'

# Get key details
cat program-name-scan/program-name_results.json | jq '.[] | select(.rce_confirmed == true) | {url, payload: .rce_test.payload_used, endpoint: .rce_test.successful_endpoint}'

# View CVE summary
cat program-name-scan/program-name_cve_enriched.json | jq '.cve_summary'
```

---

## Results & Reporting

### Results JSON Structure

```json
{
  "url": "https://target.com",
  "rce_confirmed": true,
  "confidence": "critical",
  "rce_test": {
    "rce_confirmed": true,
    "payload_used": "unix_shell",
    "successful_endpoint": "/_next/rsc",
    "os_detected": {"os": "linux", "confidence": "high"}
  },
  "request_details": {
    "method": "POST",
    "url": "https://target.com/_next/rsc",
    "headers": {...},
    "proxy_ip": "203.0.113.42"
  },
  "curl_command": "curl -X POST ...",
  "reproduction_steps": "... (full analyst guide) ..."
}
```

### Bug Bounty Reports

**Generate static reports (no API key needed):**
```bash
python -m src.reporting.cli -i results.json -o reports/
```

**Generate AI-enhanced reports (requires ANTHROPIC_API_KEY):**
```bash
python -m src.reporting.cli -i results.json -o reports/ --ai
```

The `reproduction_steps` field in results JSON contains complete analyst guide with:
- Vulnerability explanation
- Manual verification process
- Callback setup instructions
- Request details and curl command
- Verification checklist
- Impact statement
- Remediation guidance

---

## Troubleshooting

### Error: "PROXY not set"

**Solution:**
```bash
export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"
echo 'export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"' >> ~/.bashrc
source ~/.bashrc
echo $PROXY  # Verify
```

### Error: "command not found: subfinder" or "command not found: httpx"

**Solution:**
```bash
# Add Go bin to PATH
echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc
source ~/.bashrc

# Verify
subfinder -version
httpx -version

# If still not found, reinstall
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
```

### Error: "No module named 'requests'"

**Solution:**
```bash
cd ~/React2Shell
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Error: "Permission denied" when running scripts

**Solution:**
```bash
cd ~/React2Shell
chmod +x scripts/*.sh
```

### Scan running very slow

**Solutions:**
```bash
# Reduce threads
./scripts/fast_scan.sh domains.txt program-name -t 20

# Skip CVE correlation
./scripts/fast_scan.sh domains.txt program-name --no-correlate

# Check if scan is running
screen -r scan-session
```

### RCE not confirming but indicators found

**Check:**
1. Callback URL is set: `echo $CALLBACK_URL`
2. Test callback: `curl "https://webhook.site/YOUR-ID?test=123"`
3. Test proxy: `curl -x $PROXY https://httpbin.org/ip`

---

## Advanced Options

All advanced options and switches are documented in the [Command Reference](#command-reference) section below.

**Common advanced options:**
- `--safe-mode` - Disable all active RCE testing (indicator-only)
- `--no-payload-test` - Disable RCE payload testing only
- `--no-waf-bypass` - Disable WAF bypass attempts
- `--use-react` - Re-scan using cached React endpoints (fast re-scan)
- `--use-subs` - Re-scan using cached subdomains
- `--callback URL` - Override callback URL
- `-t N` - Set thread count (default: 50)
- `-d N` - Set subdomain depth (1-5)

See [Command Reference](#command-reference) for complete list.

---

## Command Reference

### fast_scan.sh

**Basic usage:**
```bash
./fast_scan.sh DOMAINS_FILE OUTPUT_PREFIX [OPTIONS]
```

**Re-scan with cached files:**
```bash
./fast_scan.sh OUTPUT_PREFIX --use-react -o SCAN_FOLDER [OPTIONS]
```

**Options:**

**Basic Options:**
- `-p, --proxy URL` - Proxy URL (PROXY env var has priority)
- `-t, --threads N` - Number of threads (default: 50)
- `-o, --output DIR` - Output directory
- `-d, --depth N` - Subdomain depth (1-5)
- `-l, --log` - Enable logging
- `--ca-cert FILE` - Custom CA certificate
- `--no-correlate` - Disable CVE correlation

**Aggressive Mode Options (all enabled by default):**
- `--callback URL` - Webhook for RCE verification (or set CALLBACK_URL env var)
- `--safe-mode` - Disable ALL active testing (indicator-only scan)
- `--no-payload-test` - Disable RCE payload testing only
- `--no-waf-bypass` - Disable WAF bypass attempts only

**Cache Options:**
- `--use-react [FILE]` - Skip discovery, use cached React endpoints
- `--use-subs [FILE]` - Skip subfinder, use cached subdomains

**Examples:**
```bash
# Basic scan
./fast_scan.sh domains.txt my-scan

# Safe mode (no RCE payloads)
./fast_scan.sh domains.txt my-scan --safe-mode

# Re-scan with cached React endpoints
./fast_scan.sh my-scan --use-react -o my-scan-scan

# With explicit callback URL
./fast_scan.sh domains.txt my-scan --callback "https://webhook.site/YOUR-ID"

# Reduce threads
./fast_scan.sh domains.txt my-scan -t 20
```

### Direct Scanner CLI (python -m src.scan)

**When to use:** You already have target URLs (no discovery needed)

**Basic usage:**
```bash
python -m src.scan -f TARGETS_FILE [OPTIONS]
```

**Single target:**
```bash
python -m src.scan -u https://target.com
```

**Options:**

**Required:**
- `-f, --file FILE` - Target URLs file (or use `-u` for single URL)

**Basic Options:**
- `--proxy URL` - Proxy URL (PROXY env var has priority)
- `-o, --output FILE` - Output JSON file
- `-v, --verbose` - Verbose output
- `-t, --threads N` - Threads (default: 5)
- `--timeout N` - Timeout seconds (default: 20)
- `--delay FLOAT` - Base delay between requests (default: 1.0)
- `--no-random-delay` - Disable random delay variation

**Security Options:**
- `--verify-ssl` - Enable SSL certificate verification
- `--ca-cert PATH` - Path to custom CA certificate bundle
- `--skip-internal` - Skip internal domains (default: enabled)

**Aggressive Mode Options (default ON):**
- `--callback URL` - Webhook for RCE verification (or CALLBACK_URL env)
- `--safe-mode` - Disable all active testing
- `--no-payload-test` - Disable RCE payloads only
- `--no-waf-bypass` - Disable WAF bypass only
- `--no-cve-correlation` - Disable CVE correlation

**CVE Correlation:**
- `--nvd-api-key KEY` - NVD API key (or NVD_API_KEY env var)

**Other:**
- `--researcher HANDLE` - Bug bounty handle for X-Bug-Bounty-Handle header
- `--log-file PATH` - Log all output to file

**Examples:**
```bash
# Basic scan
python -m src.scan -f targets.txt -o results.json

# Safe mode
python -m src.scan -f targets.txt --safe-mode

# With all options
python -m src.scan -f targets.txt -o results.json -v -t 10 --timeout 20
```

### Report Generation CLI

**Basic usage:**
```bash
python -m src.reporting.cli -i INPUT_FILE -o OUTPUT_DIR [OPTIONS]
```

**Options:**
- `-i, --input FILE` - Input JSON file from scanner (required)
- `-o, --output-dir DIR` - Output directory (default: reports/)
- `--confidence LEVEL` - Minimum confidence: high, medium, low, all (default: high)
- `--ai` - Enable AI-enhanced report generation
- `--api-key KEY` - Anthropic API key (or set ANTHROPIC_API_KEY env var)

**Examples:**
```bash
# Static reports
python -m src.reporting.cli -i results.json -o reports/

# AI-enhanced reports
python -m src.reporting.cli -i results.json -o reports/ --ai

# Only high confidence findings
python -m src.reporting.cli -i results.json -o reports/ --confidence high --ai
```

---

## References

- [React Security Advisory](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components)
- [CVE-2025-55182](https://nvd.nist.gov/vuln/detail/CVE-2025-55182)
- [Assetnote Scanner](https://github.com/assetnote/react2shell-scanner)
- [lachlan2k POCs](https://github.com/lachlan2k/React2Shell-CVE-2025-55182-original-poc)

---

## Important Notes

- **Environment Variables:** If `PROXY`, `CALLBACK_URL`, `NVD_API_KEY`, or `ANTHROPIC_API_KEY` are set as environment variables, they will be used automatically with highest priority.
- **Screen Sessions:** Always use screen for long scans - detach (`Ctrl+A`, then `D`) so scans continue even if your SSH connection drops.
- **Ethical Use:** The goal is to prove the vulnerability exists safely. Math calculations (41*271=11111) and callback verification are sufficient evidence. Never cause actual harm.

---

## License

See LICENSE file for details.
