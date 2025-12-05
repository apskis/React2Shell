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

### Complete Installation Guide

#### Step 1: Install Git
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install git -y

# macOS (if not installed)
# Git comes with Xcode Command Line Tools, or install via Homebrew:
brew install git

# Verify installation
git --version
# Should output: git version 2.x.x or higher
```

#### Step 2: Install Python 3.8+ and pip
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install python3 python3-pip python3-venv -y

# macOS (if not installed)
# Python 3 usually comes pre-installed, or install via Homebrew:
brew install python3

# Verify Python installation
python3 --version
# Should output: Python 3.8.x or higher

# Verify pip installation
pip3 --version
# Should output: pip 23.x.x or higher

# Upgrade pip to latest version
pip3 install --upgrade pip
```

#### Step 3: Install Latest Go Version
```bash
# Ubuntu/Debian - Install latest Go (1.24.11)
# Remove old Go if exists
sudo rm -rf /usr/local/go

# Download latest Go
cd /tmp
wget https://go.dev/dl/go1.24.11.linux-amd64.tar.gz

# Extract to /usr/local
sudo tar -C /usr/local -xzf go1.24.11.linux-amd64.tar.gz

# Clean up downloaded file
rm go1.24.11.linux-amd64.tar.gz

# macOS - Install via Homebrew (recommended)
brew install go

# Or download manually for macOS:
# cd /tmp
# wget https://go.dev/dl/go1.24.11.darwin-amd64.tar.gz
# sudo rm -rf /usr/local/go
# sudo tar -C /usr/local -xzf go1.24.11.darwin-amd64.tar.gz
# rm go1.24.11.darwin-amd64.tar.gz

# Verify Go installation
go version
# Should output: go version go1.24.11 or higher
```

#### Step 4: Update PATH for Go
```bash
# Add Go to PATH permanently
# For bash (most Linux systems):
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc
source ~/.bashrc

# For zsh (macOS default):
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.zshrc
source ~/.zshrc

# Verify PATH is set correctly
echo $PATH | grep go
# Should show: /usr/local/go/bin

# Test Go commands
which go
go env GOPATH
```

#### Step 5: Install Go Tools (subfinder, httpx)
```bash
# Install subfinder (subdomain enumeration)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Install httpx (HTTP probing and tech detection)
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Verify installations
subfinder -version
httpx -version
```

#### Step 6: Install jq (JSON processor)
```bash
# Ubuntu/Debian
sudo apt install jq -y

# macOS
brew install jq

# Windows (via chocolatey)
choco install jq

# Verify installation
jq --version
# Should output: jq-1.6 or similar
```

### Quick Verification Checklist
```bash
# Run all these commands to verify everything is installed:
git --version          # Should show git 2.x+
python3 --version      # Should show Python 3.8+
pip3 --version        # Should show pip 23.x+
go version            # Should show go 1.24.11+
subfinder -version    # Should show subfinder version
httpx -version        # Should show httpx version
jq --version          # Should show jq version

# Check PATH includes Go
echo $PATH | grep -o "/usr/local/go/bin\|~/go/bin"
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
