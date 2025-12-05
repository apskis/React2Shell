# React2Shell Scanner Suite - Quick Start Guide

## Overview

This suite scans for CVE-2025-55182 (React Server Components vulnerability).

**Files:**
| File | Purpose |
|------|---------|
| `fast_scan.sh` | Main wrapper script (recommended) |
| `quick_check_proxy.py` | Fast triage scanner |
| `react_scanner_proxy.py` | Full detailed scanner |
| `analyze_results.py` | Generate bug bounty reports |
| `safe_poc_validator.py` | Validate specific targets |
| `setup_webshare_proxies.py` | Configure proxy settings |

---

## Step 1: Install Dependencies

```bash
pip3 install -r requirements.txt
```

---

## Step 2: Get Proxy Credentials

Get rotating proxy credentials from [Webshare.io](https://proxy.webshare.io/):
1. Sign up / Login
2. Go to Dashboard > Proxy List > Rotating Residential
3. Copy your **username** and **password**

Your proxy URL format:
```
http://USERNAME:PASSWORD@p.webshare.io:80
```

---

## Step 3: Create Targets File

Create `targets.txt` with one URL per line:

```bash
# Example targets.txt
https://example1.com
https://example2.com
https://target-app.io
```

---

## Step 4: Run Scanner

### Option A: Using fast_scan.sh (Recommended)

```bash
# Quick scan (fast triage)
./fast_scan.sh -f targets.txt -p "http://USER:PASS@p.webshare.io:80"

# Full scan with reports
./fast_scan.sh -f targets.txt -p "http://USER:PASS@p.webshare.io:80" -m full

# Custom threads
./fast_scan.sh -f targets.txt -p "http://USER:PASS@p.webshare.io:80" -t 20
```

### Option B: Run Scripts Directly

```bash
# Quick check (fast)
python3 quick_check_proxy.py -f targets.txt --proxy-url "http://USER:PASS@p.webshare.io:80"

# Full scan
python3 react_scanner_proxy.py -f targets.txt --proxy-url "http://USER:PASS@p.webshare.io:80" -v -o results.json

# Generate reports
python3 analyze_results.py -i results.json -o reports/ --confidence high
```

---

## Step 5: Review Results

After a full scan:
- JSON results in `results/scan_TIMESTAMP.json`
- Markdown reports in `results/reports_TIMESTAMP/`

---

## Command Reference

### fast_scan.sh

```
Usage: ./fast_scan.sh [OPTIONS]

Options:
  -f, --file FILE      Targets file (default: targets.txt)
  -p, --proxy URL      Rotating proxy URL (required)
  -m, --mode MODE      quick or full (default: quick)
  -t, --threads NUM    Thread count (default: 10)
  -o, --output DIR     Output directory (default: results)
  -h, --help           Show help
```

### react_scanner_proxy.py

```
Options:
  -f, --file FILE      Targets file (required)
  --proxy-url URL      Rotating proxy endpoint
  --proxy-file FILE    Proxy list file (alternative)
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
Options:
  -i, --input FILE     Input JSON from scanner (required)
  -o, --output-dir DIR Output directory (default: reports)
  --confidence LEVEL   high, medium, low, or all
```

---

## Workflow Summary

```
1. Install deps          pip3 install -r requirements.txt
2. Create targets        nano targets.txt
3. Quick scan            ./fast_scan.sh -f targets.txt -p "PROXY_URL"
4. Review findings       (check terminal output)
5. Full scan             ./fast_scan.sh -f targets.txt -p "PROXY_URL" -m full
6. Review reports        ls results/reports_*/
7. Submit to programs    (use generated markdown reports)
```

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `requests` not found | Run `pip3 install -r requirements.txt` |
| Proxy connection error | Verify proxy credentials |
| SSL errors | Add `--verify-ssl` flag or check target URL |
| Rate limited | Reduce threads `-t 5` or increase delay |
| No results | Check targets.txt format (one URL per line) |
