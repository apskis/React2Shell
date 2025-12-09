# React2Shell Scanner

**Version:** v2.22 | **Updated:** December 8, 2025

Comprehensive scanner for CVE-2025-55182 (React Server Components RCE). Includes active RCE payload testing, OS fingerprinting, WAF bypass, callback verification, and automatic NVD CVE correlation.

## Features

- 🔥 **Aggressive RCE Payload Testing** - Multiple payload variants (Assetnote, lachlan2k POCs, PowerShell)
- 🎯 **OS Fingerprinting** - Auto-detects Windows/Linux, uses appropriate payloads
- 🛡️ **WAF Bypass** - 128KB junk data prepending to evade inspection
- ⚡ **Stop-on-RCE** - Scanning stops immediately when RCE confirmed
- 🔔 **Callback Verification** - Webhook support for definitive proof
- 📊 **NVD CVE Correlation** - Automatic search for related CVEs in National Vulnerability Database
- 📝 **Reproduction Steps** - Full instructions for bug bounty analysts
- 🔍 **Subdomain Discovery** - Integrated subfinder and httpx for attack surface mapping

## Quick Start

### Prerequisites

- **Linux VPS** (Ubuntu/Debian recommended)
- **Proxy service** account ([Webshare.io](https://proxy.webshare.io/) recommended)
- **Optional:** NVD API key ([Request here](https://nvd.nist.gov/developers/request-an-api-key))
- **Optional:** Webhook.site URL for callback verification

### Installation

```bash
# 1. Install dependencies
sudo apt update
sudo apt install python3 python3-pip python3-venv jq screen git -y

# Install Go 1.24+
sudo rm -rf /usr/local/go
cd /tmp
wget https://go.dev/dl/go1.24.11.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.24.11.linux-amd64.tar.gz
rm go1.24.11.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc
source ~/.bashrc

# Install Go tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# 2. Clone and setup
git clone https://github.com/apskis/React2Shell.git
cd React2Shell
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
chmod +x *.py *.sh

# 3. Configure screen (recommended for long scans)
cat > ~/.screenrc << 'EOF'
defscrollback 10000
autodetach on
vbell off
EOF

# 4. Set environment variables
export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"
export CALLBACK_URL="https://webhook.site/YOUR-ID"  # Optional but recommended
export NVD_API_KEY="your-api-key-here"  # Optional but recommended

# Make persistent
echo 'export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"' >> ~/.bashrc
echo 'export CALLBACK_URL="https://webhook.site/YOUR-ID"' >> ~/.bashrc
echo 'export NVD_API_KEY="your-api-key-here"' >> ~/.bashrc
source ~/.bashrc
```

### Basic Usage

```bash
# Start screen session (recommended)
screen -S scan-session
source venv/bin/activate

# Create target file
echo "target.com" > domains.txt

# Run aggressive scan (default)
./fast_scan.sh domains.txt program-name

# Detach from screen: Ctrl+A, then D
# Reattach later: screen -r scan-session
```

### View Results

```bash
# View RCE confirmed targets
cat program-name-scan/program-name_results.json | jq '.[] | select(.rce_confirmed == true)'

# Get key details
cat program-name-scan/program-name_results.json | jq '.[] | select(.rce_confirmed == true) | {url, payload: .rce_test.payload_used, endpoint: .rce_test.successful_endpoint}'
```

## Scan Modes

### Aggressive Mode (Default)

Sends RCE payloads to confirm vulnerability. If `CALLBACK_URL` is set as an environment variable, it's automatically used for RCE verification.

```bash
./fast_scan.sh domains.txt program-name
```

**What it does:**
1. OS fingerprints target (Windows/Linux)
2. Sends appropriate payloads (Unix shell / PowerShell)
3. Checks for RCE confirmation (X-Action-Redirect header, response body, callback)
4. If RCE confirmed → stops scanning, reports immediately
5. If not confirmed → continues with indicator-based detection

### Safe Mode

Indicator-only detection, no code execution:

```bash
./fast_scan.sh domains.txt program-name --safe-mode
```

## Advanced Usage

### Scan Options

```bash
# Safe mode (no RCE testing)
./fast_scan.sh domains.txt program-name --safe-mode

# With explicit callback URL (overrides env var)
./fast_scan.sh domains.txt program-name --callback "https://webhook.site/YOUR-ID"

# Re-scan with cached results
./fast_scan.sh program-name --use-react -o program-name-scan

# Single target testing
echo "https://target.com" > single.txt
python3 react_scanner_proxy.py -f single.txt --proxy "$PROXY" --callback "$CALLBACK_URL" -o result.json
```

### Payload Variants

The scanner automatically tries multiple payload variants based on detected OS:

| Payload | OS | Description |
|---------|-----|-------------|
| `unix_shell` | Linux | Shell command execution |
| `windows_powershell` | Windows | PowerShell execution |
| `lachlan_simple` | Both | Flight protocol exploitation |
| `webpack_gadget` | Both | Webpack-specific gadget chain |

**Verification:** All payloads calculate `41 * 271 = 11111`. This result appears in:
- `X-Action-Redirect` header
- Response body
- Callback URL parameter (`?r=11111`)

### WAF Bypass

If initial payload is blocked (403), scanner automatically tries WAF bypass by prepending 128KB of junk data to exceed WAF inspection buffer.

### CVE Correlation

The scanner automatically correlates scan findings with known CVEs from the NVD (National Vulnerability Database). This feature is **enabled by default**.

**How it works:**
- Queries NVD API (if `NVD_API_KEY` is set) or uses local CVE database
- Searches for CVEs related to detected React/Next.js versions
- Returns CVE details including CVSS scores, descriptions, and references
- Results saved in `*_enriched.json` file

**Example output:**
```
CVE CORRELATION
============================================================
[+] Using NVD API key for enhanced lookups

Related CVEs Found: 3
  [CRITICAL] CVE-2025-55182 - 5 target(s)
       React Server Components RCE via malicious RSC payload...
  [HIGH] CVE-2024-34350 - 3 target(s)
       Next.js Server Actions redirect bypass...
```

## Output Files

All files are saved in `{program}-scan/` folder:

| File | Description |
|------|-------------|
| `{program}_subs.txt` | Discovered subdomains |
| `{program}_httpx.json` | Tech detection results |
| `{program}_react.txt` | Filtered React/Next.js URLs |
| `{program}_results.json` | **Main results with RCE confirmation** |
| `{program}_cve_enriched.json` | **CVE-enriched results with NVD search data** |
| `{program}_reports/` | Bug bounty reports |

### Results JSON Structure

```json
{
  "url": "https://target.com",
  "rce_confirmed": true,
  "confidence": "critical",
  "confidence_score": 100,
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
    "body": "...",
    "response_status": 200
  },
  "curl_command": "curl -X POST ...",
  "reproduction_steps": "... (full analyst guide) ..."
}
```

## Bug Bounty Reporting

The `reproduction_steps` field in results JSON contains a complete analyst guide including:
- Vulnerability explanation (CVE-2025-55182, affected versions)
- Callback setup instructions
- Request details (headers, payload, expected result)
- Curl command (ready to copy/paste)
- Verification methods
- Impact statement (CVSS 10.0, attack scenarios)
- Remediation instructions

**Evidence to collect:**
1. Screenshot of RCE confirmation output
2. Screenshot of webhook.site showing callback
3. The curl command from results
4. Response headers (especially `X-Action-Redirect`)

## Configuration

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `PROXY` | Yes | Proxy URL (e.g., `http://user:pass@p.webshare.io:80`) |
| `CALLBACK_URL` | Recommended | Webhook URL for RCE verification (auto-used in aggressive mode) |
| `NVD_API_KEY` | Optional | NVD API key for live CVE lookups (higher rate limits) |

### Screen Configuration

Screen keeps scans running after disconnecting from SSH. Configuration is saved in `~/.screenrc`:

```bash
# Common screen commands
screen -S scan-session    # Start new session
screen -ls                # List sessions
screen -r scan-session    # Reattach
# Detach: Ctrl+A, then D
```

## Troubleshooting

### "PROXY not set" error
```bash
export PROXY="http://user:pass@p.webshare.io:80"
# Don't use sudo - it doesn't preserve env vars
```

### SSL/Certificate errors
```bash
./fast_scan.sh domains.txt name --ca-cert /path/to/ca.pem
```

### Scan running slow
```bash
# Reduce threads
./fast_scan.sh domains.txt name -t 20

# Skip CVE correlation
./fast_scan.sh domains.txt name --no-correlate
```

### RCE not confirming but indicators found
- Target may have patched version
- WAF may be blocking (try manually with WAF bypass)
- Verify callback URL is set correctly if using callback verification

## Command Reference

### fast_scan.sh

```
Usage: ./fast_scan.sh DOMAINS_FILE OUTPUT_PREFIX [OPTIONS]

Options:
  -p, --proxy URL       Proxy URL (or set PROXY env var)
  -t, --threads N       Number of threads (default: 50)
  -o, --output DIR      Output directory
  -d, --depth N         Subdomain depth (1-5)
  -l, --log             Enable logging
  --ca-cert FILE        Custom CA certificate
  --no-correlate        Disable CVE correlation

Aggressive Mode Options (v2.22):
  --callback URL        Webhook for RCE verification (or set CALLBACK_URL env var)
  --safe-mode           Indicator-only (no RCE testing)
  --no-payload-test     Disable RCE payloads
  --no-waf-bypass       Disable WAF bypass

Cache Options:
  --use-react [FILE]    Skip discovery, use cached React endpoints
  --use-subs [FILE]     Skip subfinder, use cached subdomains
```

### react_scanner_proxy.py

```
Usage: python3 react_scanner_proxy.py -f TARGETS [OPTIONS]

Required:
  -f, --file FILE       Target URLs file

Options:
  --proxy URL           Proxy URL
  -o, --output FILE     Output JSON file
  -v, --verbose         Verbose output
  -t, --threads N       Threads (default: 5)
  --timeout N           Timeout seconds (default: 20)

Aggressive Mode (default ON):
  --callback URL        Webhook for RCE verification (or CALLBACK_URL env)
  --safe-mode           Disable all active testing
  --no-payload-test     Disable RCE payloads only
  --no-waf-bypass       Disable WAF bypass only
  --no-cve-correlation  Disable CVE correlation
```

## Important Notes

- **Automatic Callback Usage**: If `CALLBACK_URL` is set as an environment variable, aggressive mode will automatically use it for RCE verification. No need to specify `--callback` unless you want to override it.
- **Screen Sessions**: Always use screen for long scans - detach (Ctrl+A, then D) so scans continue even if your SSH connection drops.
- **Ethical Use**: The goal is to prove the vulnerability exists safely. Math calculations (41*271=11111) and callback verification are sufficient evidence. Never cause actual harm.

## References

- [React Security Advisory](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components)
- [CVE-2025-55182](https://nvd.nist.gov/vuln/detail/CVE-2025-55182)
- [Assetnote Scanner](https://github.com/assetnote/react2shell-scanner)
- [lachlan2k POCs](https://github.com/lachlan2k/React2Shell-CVE-2025-55182-original-poc)

## License

See LICENSE file for details.

---

**Remember:** The goal is to prove the vulnerability exists safely. Math calculations (41*271=11111) and callback verification are sufficient evidence. Never cause actual harm.

