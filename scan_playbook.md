# React2Shell Scanner Playbook

## Overview

Scanner suite for CVE-2025-55182 (React Server Components RCE).

| File | Purpose |
|------|---------|
| `fast_scan.sh` | Main wrapper script (recommended) |
| `quick_check_proxy.py` | Fast triage scanner |
| `react_scanner_proxy.py` | Full detailed scanner |
| `analyze_results.py` | Generate bug bounty reports |
| `safe_poc_validator.py` | Validate specific targets (see poc_playbook.md) |
| `safe_poc.py` | Safe PoC demonstration (see poc_playbook.md) |
| `math_poc.py` | Math-based PoC proving code execution (see poc_playbook.md) |
| `controlled_test.py` | Callback verification PoC (see poc_playbook.md) |
| `setup_webshare_proxies.py` | Configure proxy settings |

---

## Prerequisites

### Complete Installation Guide

#### Step 1: Install Git
```bash
sudo apt update
sudo apt install git -y

# Verify installation
git --version
# Should output: git version 2.x.x or higher
```

#### Step 2: Install Python 3.8+ and pip
```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv -y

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
# Remove old Go if exists
sudo rm -rf /usr/local/go

# Download latest Go (1.24.11)
cd /tmp
wget https://go.dev/dl/go1.24.11.linux-amd64.tar.gz

# Extract to /usr/local
sudo tar -C /usr/local -xzf go1.24.11.linux-amd64.tar.gz

# Clean up downloaded file
rm go1.24.11.linux-amd64.tar.gz

# Verify Go installation
go version
# Should output: go version go1.24.11 or higher
```

#### Step 4: Update PATH for Go
```bash
# Add Go to PATH permanently
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc
source ~/.bashrc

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
sudo apt install jq -y

# Verify installation
jq --version
# Should output: jq-1.6 or similar
```

#### Step 7: Install screen (Terminal Multiplexer - Prevents Disconnection)
```bash
sudo apt install screen -y

# Verify installation
screen -version
# Should output: Screen version 4.x.x
```

#### Step 8: Setup Screen Session and Virtual Environment

After installing all required packages, set up your persistent scanning environment:

```bash
# 1. Start a screen session (prevents disconnection)
screen -S react-scan

# 2. Create virtual environment (required for Ubuntu 24+ due to PEP 668)
python3 -m venv venv

# 3. Activate virtual environment
source venv/bin/activate
# Your prompt will show (venv) at the beginning

# 4. Install Python dependencies
pip install -r requirements.txt

# 5. Verify installation
python3 -c "import requests; print('Dependencies OK')"

# 6. Make scripts executable (IMPORTANT - Don't forget this!)
chmod +x *.py *.sh

# Verify scripts are executable
ls -l *.py *.sh | grep -E "^-rwx"

# You're now ready to run scans!
# To detach from screen: Press Ctrl+A, then D
# To reattach later: screen -r react-scan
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
screen -version       # Should show screen version 4.x+

# Check PATH includes Go
echo $PATH | grep -o "/usr/local/go/bin\|~/go/bin"
```

### Python Packages

**Note:** Ubuntu 24+ blocks global `pip` installations (PEP 668). Virtual environment setup is covered in Step 8 above.

Installs:
- `requests>=2.31.0` - HTTP library
- `urllib3>=2.0.0` - HTTP client

---

## Setup

### 1. Setup Complete

If you followed Step 8 in Prerequisites, your screen session and virtual environment are already set up. If not, follow Step 8 above.

**Important:** Make sure scripts are executable (done in Step 8, but if you missed it):
```bash
# Make scripts executable (run from project directory)
chmod +x *.py *.sh
```

**Always activate your virtual environment before running scans:**
```bash
# If not already in screen session
screen -r react-scan

# Activate virtual environment (if not already active)
source venv/bin/activate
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

### PoC Testing

For proof-of-concept testing on vulnerable targets, see **[poc_playbook.md](poc_playbook.md)**.

The PoC playbook includes:
- Safe validation scripts
- Benign impact demonstration
- Callback verification testing
- Bug bounty report templates
- Evidence collection guidelines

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

### Running Long Scans

Your screen session and virtual environment are already set up (Step 8). Now you can run scans:

```bash
# Make sure you're in screen session with venv activated
screen -r react-scan
source venv/bin/activate

# Create targets file
nano targets.txt

# Run your scan
./fast_scan.sh -f targets.txt -p "http://USER:PASS@p.webshare.io:80" -m full

# Detach from screen (keeps scan running): Press Ctrl+A, then D
# Your scan continues running in the background

# Reattach to see progress later
screen -r react-scan

# List all screen sessions
screen -ls

# Kill a screen session (when done)
screen -X -S react-scan quit
```

### Basic Workflow

```
1. Install required system packages (Steps 1-7 in Prerequisites)
   - Git, Python, Go, jq, screen

2. Setup screen session and virtual environment (Step 8)
   - Start screen: screen -S react-scan
   - Create venv: python3 -m venv venv
   - Activate venv: source venv/bin/activate
   - Install dependencies: pip install -r requirements.txt

3. Create targets file
   nano targets.txt

4. Run your scan
   ./fast_scan.sh -f targets.txt -p "http://USER:PASS@p.webshare.io:80" -m full

5. Detach from screen (keeps scan running)
   Press: Ctrl+A, then D

6. Reattach later to check progress
   screen -r react-scan

7. View results
   ls results/reports_*/

8. Submit reports to bug bounty programs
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
