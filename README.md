# React2Shell Scanner

**Version:** v2.30.0 | **Updated:** December 2025

Comprehensive scanner for CVE-2025-55182 (React Server Components RCE). Includes active RCE payload testing, OS fingerprinting, WAF bypass, callback verification, automatic NVD CVE correlation, and AI-powered analysis.

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [Prerequisites](#prerequisites)
3. [Installation](#installation)
4. [Automatic Domain Updates](#automatic-domain-updates)
5. [Running Scans](#running-scans)
6. [Re-Scanning with Cached Data](#re-scanning-with-cached-data)
7. [Results & Reports](#results--reports)
8. [Command Reference](#command-reference)
9. [Troubleshooting](#troubleshooting)

---

## Quick Start

Already have React2Shell installed? Here's the fastest path to scanning:

```bash
# 1. Start screen session (keeps scan running if SSH disconnects)
screen -S scan

# 2. Navigate to project
cd ~/React2Shell

# 3. Setup venv (first time only)
python3 -m venv venv

# 4. Activate virtual environment
source venv/bin/activate

# 5. Install dependencies (first time only)
pip install -r requirements.txt

# 6. Verify proxy is set
echo $PROXY  # Must show your proxy URL

# 7. Create target file (or use auto-updated domains.txt)
echo "target.com" > domains.txt

# 8. Run scan
./scripts/fast_scan.sh domains.txt my-program

# 9. Detach from screen: Ctrl+A, then D
# 10. Reattach later: screen -r scan
```

---

## Prerequisites

| Requirement | Description | How to Get |
|-------------|-------------|------------|
| Linux VPS | Ubuntu/Debian with SSH access | Any VPS provider |
| Proxy | Rotating proxy service | [Webshare.io](https://proxy.webshare.io/) |
| NVD API Key | CVE correlation (optional) | [Request here](https://nvd.nist.gov/developers/request-an-api-key) |
| Callback URL | RCE verification (optional) | [webhook.site](https://webhook.site) |
| Anthropic API | AI analysis (optional) | [console.anthropic.com](https://console.anthropic.com/) |

---

## Installation

Follow these steps in order on a fresh VPS.

### 1. System Setup

```bash
# Update packages
sudo apt update && sudo apt upgrade -y

# Install Python, Git, utilities
sudo apt install python3 python3-pip python3-venv git jq screen -y
```

### 2. Install Go

```bash
cd /tmp
wget https://go.dev/dl/go1.24.11.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.24.11.linux-amd64.tar.gz
rm go1.24.11.linux-amd64.tar.gz

# Add to PATH
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc
source ~/.bashrc

# Verify
go version
```

### 3. Install Go Tools

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Verify
subfinder -version && httpx -version
```

### 4. Clone Repository

```bash
cd ~
git clone https://github.com/apskis/React2Shell.git
cd React2Shell
```

### 5. Setup Python Environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
chmod +x scripts/*.sh
```

**Important:** Activate the virtual environment every new terminal session:
```bash
cd ~/React2Shell && source venv/bin/activate
```

### 6. Configure Environment Variables

```bash
# REQUIRED: Proxy (get from Webshare.io dashboard)
export PROXY="http://USERNAME:PASSWORD@p.webshare.io:80"

# OPTIONAL: Callback for RCE verification
export CALLBACK_URL="https://webhook.site/YOUR-ID"

# OPTIONAL: NVD API for CVE lookups
export NVD_API_KEY="your-nvd-api-key"

# OPTIONAL: Anthropic for AI analysis
export ANTHROPIC_API_KEY="sk-ant-api03-your-key"
pip install anthropic>=0.39.0

# Make persistent
cat >> ~/.bashrc << 'EOF'
export PROXY="http://USERNAME:PASSWORD@p.webshare.io:80"
export CALLBACK_URL="https://webhook.site/YOUR-ID"
export NVD_API_KEY="your-nvd-api-key"
export ANTHROPIC_API_KEY="sk-ant-api03-your-key"
EOF
source ~/.bashrc
```

### 7. Setup Screen (Recommended)

```bash
cat > ~/.screenrc << 'EOF'
defscrollback 10000
autodetach on
vbell off
EOF
```

**Screen commands:**
| Command | Action |
|---------|--------|
| `screen -S name` | Start new session |
| `screen -r name` | Reattach to session |
| `screen -ls` | List sessions |
| `Ctrl+A, D` | Detach (scan keeps running) |

---

## Automatic Domain Updates

Keep your `domains.txt` updated with the latest bug bounty targets from [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data).

### Manual Update

```bash
./scripts/update_domains.sh
```

### Setup Cron Job (Recommended)

Run daily at 3:00 AM to keep domains fresh:

```bash
# Open crontab editor
crontab -e

# Add this line (update path if needed)
0 3 * * * /root/React2Shell/scripts/update_domains.sh
```

**Alternative schedules:**

| Schedule | Cron Expression |
|----------|-----------------|
| Daily at 3 AM | `0 3 * * *` |
| Every 12 hours | `0 */12 * * *` |
| Every 6 hours | `0 */6 * * *` |
| Weekly (Sunday 3 AM) | `0 3 * * 0` |

### Verify Cron Job

```bash
# List your cron jobs
crontab -l

# Check update logs
cat ~/React2Shell/logs/domain_update.log
```

**What the script does:**
- Downloads latest domains from GitHub (35,000+ bug bounty targets)
- Saves to `domains.txt` in the React2Shell root folder
- Logs activity to `logs/domain_update.log`

---

## Running Scans

### Choose Your Script

| Script | Use When |
|--------|----------|
| `fast_scan.sh` | Full pipeline: subdomains → tech detection → scan |
| `scan_program.sh` | Same as fast_scan.sh with `-n` name flag |
| `python -m src.scan` | Direct scan (you already have target URLs) |

### Full Scan (Recommended)

Discovers subdomains, filters for React/Next.js, then scans for CVE-2025-55182.

```bash
# Syntax
./scripts/fast_scan.sh DOMAINS_FILE OUTPUT_NAME [OPTIONS]

# Example
./scripts/fast_scan.sh domains.txt google-vdp
```

**What happens:**
1. **Subfinder** → Discovers subdomains
2. **httpx** → Probes for live hosts, detects React/Next.js
3. **React2Shell** → Scans for CVE-2025-55182
4. **CVE Correlation** → Maps findings to NVD database
5. **Reports** → Generates bug bounty reports

### Direct URL Scan

When you already have a list of URLs to scan (skip discovery).

```bash
# Single target
python -m src.scan -u https://target.com --report-dir ./reports

# From file
python -m src.scan -f targets.txt -o results.json --report-dir ./reports
```

### Scan Modes

| Mode | Flag | Description |
|------|------|-------------|
| **Aggressive** | (default) | Full RCE testing with payloads |
| **Safe** | `--safe-mode` | Indicator-only, no RCE payloads |
| **No Payloads** | `--no-payload-test` | Disable RCE payloads only |
| **No WAF Bypass** | `--no-waf-bypass` | Disable WAF bypass only |

```bash
# Safe mode example
./scripts/fast_scan.sh domains.txt my-program --safe-mode
```

---

## Re-Scanning with Cached Data

After running a scan, you can re-scan faster by skipping discovery stages.

### Skip Subfinder Only (`--use-subs`)

Uses cached subdomains file, still runs httpx for tech detection.

```bash
# Auto-detect from scan folder
./scripts/fast_scan.sh my-program --use-subs -o my-program-scan

# With specific file
./scripts/fast_scan.sh my-program --use-subs my-program-scan/my-program_subs.txt -o my-program-scan
```

### Skip All Discovery (`--use-react`)

Uses cached React endpoints, skips both subfinder and httpx. **Fastest re-scan.**

```bash
# Auto-detect from scan folder
./scripts/fast_scan.sh my-program --use-react -o my-program-scan

# With specific file
./scripts/fast_scan.sh my-program --use-react my-program-scan/my-program_react.txt -o my-program-scan
```

### Comparison

| Mode | Subfinder | httpx | React2Shell |
|------|-----------|-------|-------------|
| Normal | Runs | Runs | Runs |
| `--use-subs` | **Skipped** | Runs | Runs |
| `--use-react` | **Skipped** | **Skipped** | Runs |

---

## Results & Reports

### Output Files

All files saved in `{name}-scan/` folder:

| File | Description |
|------|-------------|
| `{name}_subs.txt` | Discovered subdomains |
| `{name}_httpx.json` | Tech detection results |
| `{name}_react.txt` | Filtered React/Next.js URLs |
| `{name}_results.json` | Scan results with RCE status |
| `{name}_cve_enriched.json` | CVE-enriched results |

### Markdown Reports (`--report-dir`)

Generate comprehensive markdown reports:

```bash
python -m src.scan -f targets.txt --report-dir ./reports
```

**Generated files:**

| File | Description |
|------|-------------|
| `scan_report.md` | Full scan metrics, CVEs, vulnerable targets |
| `linux_hosts.md` | Linux hosts grouped by version |
| `windows_hosts.md` | Windows hosts grouped by version |
| `other_hosts.md` | Unknown OS hosts |
| `ai_analysis.md` | AI-powered analysis (if API key set) |

### AI-Powered Analysis

Automatically generates after scan when `ANTHROPIC_API_KEY` is set:

```bash
export ANTHROPIC_API_KEY="sk-ant-api03-..."
python -m src.scan -f targets.txt --report-dir ./reports
```

**AI analysis includes:**
- Findings explanation and confidence breakdown
- Manual testing recommendations with curl commands
- CVE-specific testing guidance with free tools
- Prioritized list of targets to investigate
- Next steps and immediate actions

**Disable AI analysis:**
```bash
python -m src.scan -f targets.txt --report-dir ./reports --no-ai-analysis
```

### Viewing Results

```bash
# View RCE confirmed targets
cat results.json | jq '.[] | select(.rce_confirmed == true)'

# Get key details
cat results.json | jq '.[] | select(.rce_confirmed == true) | {url, payload: .rce_test.payload_used}'

# View CVE summary
cat cve_enriched.json | jq '.cve_summary'
```

---

## Command Reference

### fast_scan.sh

```bash
# Full scan
./scripts/fast_scan.sh DOMAINS_FILE OUTPUT_NAME [OPTIONS]

# Re-scan with cache
./scripts/fast_scan.sh OUTPUT_NAME --use-react -o SCAN_FOLDER
./scripts/fast_scan.sh OUTPUT_NAME --use-subs -o SCAN_FOLDER
```

| Option | Description |
|--------|-------------|
| `-p, --proxy URL` | Proxy URL (or set PROXY env var) |
| `-t, --threads N` | Thread count (default: 50) |
| `-o, --output DIR` | Output directory |
| `-d, --depth N` | Subdomain depth 1-5 (default: 1) |
| `--callback URL` | Webhook for RCE verification |
| `--safe-mode` | Disable all active testing |
| `--no-payload-test` | Disable RCE payloads only |
| `--no-waf-bypass` | Disable WAF bypass only |
| `--no-correlate` | Disable CVE correlation |
| `--use-subs [FILE]` | Skip subfinder, use cached subs |
| `--use-react [FILE]` | Skip all discovery, use cached React URLs |

### python -m src.scan

```bash
# From file
python -m src.scan -f TARGETS_FILE [OPTIONS]

# Single URL
python -m src.scan -u https://target.com [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `-f, --file FILE` | Target URLs file |
| `-u, --url URL` | Single target URL |
| `-o, --output FILE` | Output JSON file |
| `--report-dir DIR` | Generate markdown reports |
| `-t, --threads N` | Thread count (default: 5) |
| `--timeout N` | Request timeout (default: 20) |
| `-v, --verbose` | Verbose output |
| `--proxy URL` | Proxy URL |
| `--callback URL` | Webhook for RCE verification |
| `--safe-mode` | Disable all active testing |
| `--no-payload-test` | Disable RCE payloads |
| `--no-waf-bypass` | Disable WAF bypass |
| `--no-cve-correlation` | Disable CVE correlation |
| `--nvd-api-key KEY` | NVD API key |
| `--ai-analysis` | Enable AI analysis (default if key set) |
| `--no-ai-analysis` | Disable AI analysis |
| `--anthropic-api-key KEY` | Anthropic API key |

### Examples

```bash
# Basic full scan
./scripts/fast_scan.sh domains.txt my-program

# Safe mode (no RCE payloads)
./scripts/fast_scan.sh domains.txt my-program --safe-mode

# Re-scan with cached React endpoints (fastest)
./scripts/fast_scan.sh my-program --use-react -o my-program-scan

# Re-scan with cached subdomains (re-runs httpx)
./scripts/fast_scan.sh my-program --use-subs -o my-program-scan

# Direct scan with reports
python -m src.scan -f targets.txt -o results.json --report-dir ./reports

# Single target with verbose
python -m src.scan -u https://target.com -v --report-dir ./reports
```

---

## Troubleshooting

### "PROXY not set"

```bash
export PROXY="http://USERNAME:PASSWORD@p.webshare.io:80"
echo $PROXY  # Verify
```

### "command not found: subfinder/httpx"

```bash
echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc
source ~/.bashrc
subfinder -version  # Verify
```

### "No module named 'requests'"

```bash
cd ~/React2Shell
source venv/bin/activate
pip install -r requirements.txt
```

### Scan running slow

```bash
# Reduce threads
./scripts/fast_scan.sh domains.txt my-program -t 20

# Skip CVE correlation
./scripts/fast_scan.sh domains.txt my-program --no-correlate

# Use cached data for re-scans
./scripts/fast_scan.sh my-program --use-react -o my-program-scan
```

### RCE not confirming

1. Check callback URL: `echo $CALLBACK_URL`
2. Test callback: `curl "$CALLBACK_URL?test=1"`
3. Test proxy: `curl -x $PROXY https://httpbin.org/ip`

---

## Features

- **RCE Payload Testing** - Multiple payload variants (Assetnote, lachlan2k, PowerShell)
- **OS Fingerprinting** - Detects Windows/Linux, uses appropriate payloads
- **WAF Bypass** - 128KB junk data prepending
- **Stop-on-RCE** - Stops when RCE confirmed
- **Callback Verification** - Webhook support for proof
- **NVD CVE Correlation** - Automatic CVE lookups
- **AI Analysis** - Claude-powered post-scan analysis
- **Markdown Reports** - OS-specific host files, scan summaries
- **Subdomain Discovery** - Integrated subfinder and httpx
- **Proxy Support** - Rotating proxy with IP tracking

---

## References

- [React Security Advisory](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components)
- [CVE-2025-55182](https://nvd.nist.gov/vuln/detail/CVE-2025-55182)
- [Assetnote Scanner](https://github.com/assetnote/react2shell-scanner)
- [lachlan2k POCs](https://github.com/lachlan2k/React2Shell-CVE-2025-55182-original-poc)

---

## License

See LICENSE file for details.
