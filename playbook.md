# React2Shell Scanner Playbook

## Overview

Scanner suite for CVE-2025-55182 (React Server Components RCE).

| File | Purpose |
|------|---------|
| `fast_scan.sh` | Main wrapper script (recommended) |
| `quick_check_proxy.py` | Fast triage scanner |
| `react_scanner_proxy.py` | Full detailed scanner |
| `analyze_results.py` | Generate bug bounty reports |
| `safe_poc_validator.py` | Validate specific targets |
| `setup_webshare_proxies.py` | Configure proxy settings |

---

## Prerequisites

### System Tools

| Tool | Required | Install | Check |
|------|----------|---------|-------|
| Python 3.8+ | Yes | [python.org](https://python.org) | `python3 --version` |
| pip3 | Yes | Included with Python | `pip3 --version` |
| Bash | Yes | Pre-installed (Linux/Mac) | `bash --version` |
| subfinder | Yes | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` | `subfinder -version` |
| httpx | Yes | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` | `httpx -version` |
| jq | Yes | `apt install jq` / `brew install jq` | `jq --version` |

### Quick Install (Linux/Mac)

```bash
# Install Go tools (requires Go 1.21+)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Install jq
# Ubuntu/Debian
sudo apt install jq

# macOS
brew install jq

# Windows (via chocolatey)
choco install jq
```

### Python Packages

```bash
pip3 install -r requirements.txt
```

Installs:
- `requests>=2.31.0` - HTTP library
- `urllib3>=2.0.0` - HTTP client

---

## Setup

### 1. Install Dependencies
```bash
pip3 install -r requirements.txt
```

Or install manually:
```bash
pip3 install requests urllib3
```

### 2. Get Proxy Credentials
1. Go to [Webshare.io](https://proxy.webshare.io/)
2. Dashboard > Proxy List > Rotating Residential
3. Copy **username** and **password**

Proxy URL format:
```
http://USERNAME:PASSWORD@p.webshare.io:80
```

### 3. Create Targets File
```bash
nano targets.txt
```
Add one URL per line:
```
https://example1.com
https://example2.com
```

---

## Usage

### Quick Scan (Fast Triage)
```bash
./fast_scan.sh -f targets.txt -p "http://USER:PASS@p.webshare.io:80"
```

### Full Scan (With Reports)
```bash
./fast_scan.sh -f targets.txt -p "http://USER:PASS@p.webshare.io:80" -m full
```

### Custom Threads
```bash
./fast_scan.sh -f targets.txt -p "http://USER:PASS@p.webshare.io:80" -t 20
```

---

## Direct Script Usage

### Quick Check
```bash
python3 quick_check_proxy.py -f targets.txt --proxy-url "http://USER:PASS@p.webshare.io:80"
```

### Full Scanner
```bash
python3 react_scanner_proxy.py -f targets.txt --proxy-url "http://USER:PASS@p.webshare.io:80" -v -o results.json
```

### Generate Reports
```bash
python3 analyze_results.py -i results.json -o reports/ --confidence high
```

### Validate Single Target
```bash
python3 safe_poc_validator.py -u https://target.com --proxy "http://USER:PASS@p.webshare.io:80" -o evidence.json
```

---

## Command Reference

### fast_scan.sh
```
-f, --file FILE      Targets file (default: targets.txt)
-p, --proxy URL      Proxy URL (required)
-m, --mode MODE      quick or full (default: quick)
-t, --threads NUM    Thread count (default: 10)
-o, --output DIR     Output directory (default: results)
-h, --help           Show help
```

### react_scanner_proxy.py
```
-f, --file FILE      Targets file (required)
--proxy-url URL      Rotating proxy endpoint
--proxy-file FILE    Proxy list file
-t, --threads NUM    Thread count (default: 5)
--timeout SEC        Request timeout (default: 10)
--delay SEC          Delay between requests (default: 1.0)
--verify-ssl         Enable SSL verification
-v, --verbose        Verbose output
-o, --output FILE    Output JSON file
--format FORMAT      json, csv, or txt
```

### analyze_results.py
```
-i, --input FILE     Input JSON (required)
-o, --output-dir DIR Output directory (default: reports)
--confidence LEVEL   high, medium, low, or all
```

---

## Workflow

```
1. pip3 install -r requirements.txt
2. nano targets.txt
3. ./fast_scan.sh -f targets.txt -p "PROXY_URL"
4. Review terminal output
5. ./fast_scan.sh -f targets.txt -p "PROXY_URL" -m full
6. ls results/reports_*/
7. Submit reports to bug bounty programs
```

---

## Output

| Mode | Output |
|------|--------|
| quick | Terminal only |
| full | `results/scan_TIMESTAMP.json` + `results/reports_TIMESTAMP/` |

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `requests` not found | `pip3 install -r requirements.txt` |
| Proxy error | Check credentials |
| SSL errors | Try `--verify-ssl` flag |
| Rate limited | Reduce threads: `-t 5` |
| No results | Check targets.txt format |
