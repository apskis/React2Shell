# React2Shell Scanner

**Version:** v2.34.0 | **Updated:** December 2025

Comprehensive scanner for CVE-2025-55182 (React Server Components RCE). Includes active RCE payload testing, OS fingerprinting, WAF bypass, callback verification, automatic NVD CVE correlation, and **AI-adaptive bypass** with intelligent fallback.

> **Authorized use only.** Use this tool only on systems you are authorized to assess. Check each program's scope and rules before scanning. It sends active payloads, so a listed target is not permission by itself.

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [AI Scan Modes](#ai-scan-modes)
3. [Prerequisites](#prerequisites)
4. [Installation](#installation)
5. [Automatic Domain Updates](#automatic-domain-updates)
6. [Running Scans](#running-scans)
7. [Re-Scanning with Cached Data](#re-scanning-with-cached-data)
8. [Results & Reports](#results--reports)
9. [Command Reference](#command-reference)
10. [Troubleshooting](#troubleshooting)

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
./scripts/scan.sh domains.txt my-program

# 9. Detach from screen: Ctrl+A, then D
# 10. Reattach later: screen -r scan
```

---

## AI Scan Modes

React2Shell v2.31.0 introduces **AI-adaptive bypass** - use Claude AI to generate custom bypass techniques when static methods fail.

### Quick Reference

```
+------------------------------------------------------------------+
|                      SCAN MODE SELECTION                          |
+------------------------------------------------------------------+
|                                                                   |
|  --fast (Default)           --smart (Recommended)    --thorough   |
|  ----------------           -------------------      -----------  |
|  Static bypasses only       Static FIRST             Full AI      |
|  No AI, no API costs        AI fallback on block     assistance   |
|  Best for: Large scale      Best for: Bug bounty     Best for:    |
|                             ~$1/1k targets           New programs |
|                                                      ~$5-10/1k    |
+------------------------------------------------------------------+
```

### Usage

```bash
# FAST: No AI, just static bypasses (free)
./scripts/scan.sh domains.txt program --fast

# SMART: Static first, AI fallback (recommended)
./scripts/scan.sh domains.txt program --smart

# THOROUGH: Full AI assistance (small targets only)
./scripts/scan.sh domains.txt program --thorough
```

### What Each Mode Does

| Feature | `--fast` | `--smart` | `--thorough` |
|---------|----------|-----------|--------------|
| Static WAF bypasses (13 techniques) | Yes | Yes | Yes |
| Static auth bypasses (15 techniques) | Yes | Yes | Yes |
| Regex tech detection | Yes | Yes | Yes |
| AI WAF bypass (when static fails) | No | Yes | Yes |
| AI auth bypass (when static fails) | No | Yes | Yes |
| AI tech detection (when unsure) | No | Yes | Yes |
| AI RCE payload mutation | No | Yes | Yes |
| AI target prioritization | No | No | Yes |
| AI subdomain prediction | No | No | Yes |
| Smart User-Agent rotation | No | Yes | Yes |
| Human-like delays | No | Yes | Yes |
| Response caching (24h TTL) | No | Yes | Yes |
| Discord/Slack notifications | Yes | Yes | Yes |
| Scan resume (interrupted scans) | Yes | Yes | Yes |
| Custom bypass rules (YAML/JSON) | Yes | Yes | Yes |
| **Est. cost per 1k targets** | **$0** | **~$1** | **~$5-10** |

### How AI Bypass Works

```
+------------------------------------------------------------------+
|  BYPASS FLOW: Static First, AI Fallback                          |
+------------------------------------------------------------------+
|                                                                   |
|  1. Try request to target                                        |
|           |                                                      |
|           v                                                      |
|     200 OK? ----YES----> Continue scanning                       |
|           |                                                      |
|           NO (403/401/WAF block)                                 |
|           v                                                      |
|  2. Try ALL 28 static bypasses                                   |
|     - 13 WAF vendor techniques (Cloudflare, AWS, Akamai...)      |
|     - 15 auth bypass methods (path tricks, header spoofing...)   |
|           |                                                      |
|           v                                                      |
|     Any worked? ----YES----> Continue scanning                   |
|           |                                                      |
|           NO (all static failed)                                 |
|           v                                                      |
|  3. [--smart/--thorough only] AI Bypass                          |
|     - Send WAF response + failed attempts to Claude              |
|     - Claude analyzes blocking pattern                           |
|     - Claude suggests custom bypass for THIS specific response   |
|     - Try AI suggestion (up to 3 attempts)                       |
|                                                                   |
+------------------------------------------------------------------+
```

### When to Use Each Mode

```
+------------------------------------------------------------------+
|                      QUICK REFERENCE                              |
+------------------------------------------------------------------+
|                                                                   |
|  30,000 domains?     --> Use --fast or --smart                   |
|  5,000 domains?      --> Use --smart                             |
|  500 domains?        --> Use --smart or --thorough               |
|  New program?        --> Use --thorough (finds more)             |
|  Rescan same program?--> Use --fast (you know the targets)       |
|  Tight budget?       --> Use --fast                              |
|  Bug bounty?         --> Use --smart (best value)                |
|                                                                   |
+------------------------------------------------------------------+
```

### Response Caching (Cost Savings)

AI responses are cached locally to avoid repeat API calls and save money.

| Setting | Value |
|---------|-------|
| **Location** | `~/.cache/react2shell/ai/` |
| **TTL** | 24 hours (auto-expires) |
| **Format** | JSON files with MD5 hash keys |

**What gets cached:**

| Cache Type | Key | Benefit |
|------------|-----|---------|
| Bypass suggestions | Block signature (403 + WAF type + failed attempts) | Same WAF block = reuse across all targets |
| Tech detection | Target URL | Same URL won't be re-analyzed |
| Subdomain predictions | Domain + count bucket | Reusable as discoveries grow |

**Example savings:**
- Scanning 1,000 targets behind Cloudflare? First block triggers AI call, remaining 999 use cache = **~$0.004 instead of ~$4**
- Re-scanning same program next day? All cached = **$0**

**Clear cache manually:**
```bash
rm -rf ~/.cache/react2shell/ai/
```

### Notifications (Discord/Slack)

Get instant alerts when RCE is confirmed or when scans complete.

**Setup:**
```bash
# Option 1: Environment variable (recommended)
export NOTIFY_WEBHOOK="https://discord.com/api/webhooks/YOUR_WEBHOOK"

# Option 2: Command line
./scripts/scan.sh domains.txt program --notify "https://discord.com/api/webhooks/..."
```

**Supported platforms:**
- Discord webhooks (auto-detected from URL)
- Slack webhooks (auto-detected from URL)
- Generic webhooks (POST JSON to any endpoint)

**What triggers notifications:**

| Event | When | Priority |
|-------|------|----------|
| RCE Confirmed | Callback received, command execution verified | Immediate |
| Scan Complete | All targets processed | End of scan |

**Example Discord notification:**
```
🚨 RCE CONFIRMED!
Target: https://vulnerable.example.com
Endpoint: /_rsc
OS: Ubuntu 22.04
Payload: {"rsc":"..."}
WAF Bypass: unicode_escape
```

### Target Prioritization (Thorough Mode)

AI ranks targets by vulnerability likelihood so the most promising targets are scanned first.

**How it works:**
- Analyzes URL patterns (/_next, /api, vercel domains = higher priority)
- Considers domain type (SaaS, tech companies = higher priority)
- Checks subdomain indicators (app., dashboard., portal.)
- Results cached for 24h to reduce costs

**Usage:**
```bash
# Enabled automatically in thorough mode
./scripts/scan.sh domains.txt program --thorough

# Enable manually in any mode
python -m src.scan -f targets.txt --prioritize

# Disable even in thorough mode
./scripts/scan.sh domains.txt program --thorough --no-prioritize
```

**Output:**
```
[+] Priority distribution:
    High (7-10):   42 targets
    Medium (4-6):  156 targets
    Low (1-3):     12 targets
[+] Targets reordered by vulnerability likelihood
```

---

### Scan Resume (Interrupted Scans)

Resume interrupted scans without losing progress.

**How it works:**
- State is saved every 10 targets (configurable)
- Completed and failed URLs are tracked
- Results are preserved in state file

**Usage:**
```bash
# Start a scan (state saved automatically when using --report-dir)
./scripts/scan.sh domains.txt program --report-dir ./reports

# If scan is interrupted (Ctrl+C, network issues, etc.)...
# Resume from where you left off:
./scripts/scan.sh domains.txt program --resume --report-dir ./reports

# Start fresh even if state file exists:
./scripts/scan.sh domains.txt program --no-resume --report-dir ./reports
```

**State files:**
- Location: `{report-dir}/{program}_scan_state.json`
- Auto-renamed to `_scan_completed.json` when finished
- Contains: completed URLs, failed URLs, all results so far

**Configure save interval:**
```bash
# Save every 25 targets instead of default 10
python -m src.scan -f targets.txt --report-dir ./out --save-interval 25
```

### Custom Bypass Rules

Define your own WAF/auth bypass techniques in YAML or JSON format.

**Create example rules file:**
```bash
python -m src.scan --init-rules
# Creates custom_rules.yaml in current directory
```

**Use custom rules:**
```bash
# Load from specific file
./scripts/scan.sh domains.txt program --rules-file my_rules.yaml

# Auto-detect from common locations:
# - ./custom_rules.yaml
# - ./.react2shell/custom_rules.yaml
# - ~/.react2shell/custom_rules.yaml
```

**Example rules file (custom_rules.yaml):**
```yaml
# Custom WAF bypass techniques
waf_bypasses:
  - name: "custom_cloudflare"
    waf_types: ["cloudflare"]
    headers:
      CF-Connecting-IP: "127.0.0.1"
    priority: 10

# Custom auth bypass techniques
auth_bypasses:
  - name: "admin_path"
    headers:
      X-Original-URL: "/admin"
    priority: 10

# Custom User-Agents (added to rotation)
user_agents:
  - "CustomScanner/1.0"

# Global headers (added to all requests)
headers:
  X-Bug-Bounty: "researcher@example.com"
```

---

## Prerequisites

| Requirement | Description | How to Get |
|-------------|-------------|------------|
| Linux VPS | Ubuntu/Debian with SSH access | Any VPS provider |
| Proxy | Rotating proxy service | [Webshare.io](https://proxy.webshare.io/) |
| NVD API Key | CVE correlation (optional) | [Request here](https://nvd.nist.gov/developers/request-an-api-key) |
| Callback URL | RCE verification (optional) | [webhook.site](https://webhook.site) |
| Anthropic API | AI features (for --smart/--thorough) | [console.anthropic.com](https://console.anthropic.com/) |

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

# REQUIRED for --smart/--thorough modes: Anthropic API key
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

> **Note:** The `ANTHROPIC_API_KEY` is only needed for `--smart` and `--thorough` scan modes. If not set, the scanner automatically falls back to `--fast` mode (static bypasses only).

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

The list is a starting point, not permission. Remove any domain whose program does not allow automated scanning before you run a scan.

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
| `scan.sh` | Full pipeline: subdomains → tech detection → scan |
| `scan_program.sh` | Same as scan.sh with `-n` name flag |
| `python -m src.scan` | Direct scan (you already have target URLs) |

### Full Scan (Recommended)

Discovers subdomains, filters for React/Next.js, then scans for CVE-2025-55182.

```bash
# Syntax
./scripts/scan.sh DOMAINS_FILE OUTPUT_NAME [--fast|--smart|--thorough] [OPTIONS]

# Examples
./scripts/scan.sh domains.txt google-vdp                    # Default: --fast
./scripts/scan.sh domains.txt google-vdp --smart           # Recommended for bug bounty
./scripts/scan.sh domains.txt small-target --thorough      # Full AI (small targets)
```

**What happens:**
1. **Subfinder** → Discovers subdomains
2. **httpx** → Probes for live hosts, detects React/Next.js
3. **React2Shell** → Scans for CVE-2025-55182
   - Static WAF/auth bypasses (always)
   - AI adaptive bypass (--smart/--thorough only)
4. **CVE Correlation** → Maps findings to NVD database
5. **Reports** → Generates bug bounty reports

### Direct URL Scan

When you already have a list of URLs to scan (skip discovery).

```bash
# Single target (fast mode)
python -m src.scan -u https://target.com --report-dir ./reports

# Single target (smart mode - AI fallback)
python -m src.scan -u https://target.com --smart --report-dir ./reports

# From file
python -m src.scan -f targets.txt -o results.json --report-dir ./reports --smart
```

### Scan Modes

**AI Modes (choose one):**

| Mode | Flag | Description | Cost |
|------|------|-------------|------|
| **Fast** | `--fast` (default) | Static bypasses only | Free |
| **Smart** | `--smart` | Static first, AI fallback | ~$1/1k |
| **Thorough** | `--thorough` | Full AI assistance | ~$5-10/1k |

**Security Modes:**

| Mode | Flag | Description |
|------|------|-------------|
| **Aggressive** | (default) | Full RCE testing with payloads |
| **Safe** | `--safe-mode` | Indicator-only, no RCE payloads |
| **No Payloads** | `--no-payload-test` | Disable RCE payloads only |
| **No WAF Bypass** | `--no-waf-bypass` | Disable WAF bypass only |

```bash
# Safe mode with AI smart bypass
./scripts/scan.sh domains.txt my-program --safe-mode --smart
```

---

## Re-Scanning with Cached Data

After running a scan, you can re-scan faster by skipping discovery stages.

### Skip Subfinder Only (`--use-subs`)

Uses cached subdomains file, still runs httpx for tech detection.

```bash
# Auto-detect from scan folder
./scripts/scan.sh my-program --use-subs -o my-program-scan

# With specific file
./scripts/scan.sh my-program --use-subs my-program-scan/my-program_subs.txt -o my-program-scan
```

### Skip All Discovery (`--use-react`)

Uses cached React endpoints, skips both subfinder and httpx. **Fastest re-scan.**

```bash
# Auto-detect from scan folder
./scripts/scan.sh my-program --use-react -o my-program-scan

# With specific file
./scripts/scan.sh my-program --use-react my-program-scan/my-program_react.txt -o my-program-scan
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

### scan.sh

```bash
# Full scan with AI mode
./scripts/scan.sh DOMAINS_FILE OUTPUT_NAME [--fast|--smart|--thorough] [OPTIONS]

# Re-scan with cache
./scripts/scan.sh OUTPUT_NAME --use-react -o SCAN_FOLDER [--smart]
./scripts/scan.sh OUTPUT_NAME --use-subs -o SCAN_FOLDER [--smart]
```

| Option | Description |
|--------|-------------|
| `--fast` | Static bypasses only, no AI (free, default) |
| `--smart` | Static first, AI fallback (~$1/1k targets) |
| `--thorough` | Full AI assistance (~$5-10/1k targets) |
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
./scripts/scan.sh domains.txt my-program

# Safe mode (no RCE payloads)
./scripts/scan.sh domains.txt my-program --safe-mode

# Re-scan with cached React endpoints (fastest)
./scripts/scan.sh my-program --use-react -o my-program-scan

# Re-scan with cached subdomains (re-runs httpx)
./scripts/scan.sh my-program --use-subs -o my-program-scan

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
./scripts/scan.sh domains.txt my-program -t 20

# Skip CVE correlation
./scripts/scan.sh domains.txt my-program --no-correlate

# Use cached data for re-scans
./scripts/scan.sh my-program --use-react -o my-program-scan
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
