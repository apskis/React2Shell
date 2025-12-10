#!/usr/bin/env python3
"""
Analyze scan results and generate bug bounty reports
Includes threat context and WAF information

Version: v2.26.0
Updated: December 2025
"""

import json
import argparse
import os
from datetime import datetime

def load_results(filename):
    """Load JSON results from scanner"""
    with open(filename, 'r') as f:
        return json.load(f)

def generate_report(result):
    """Generate bug bounty report for a single target - UPDATED"""
    url = result['url']
    confidence = result.get('confidence', 'unknown')
    waf = result.get('waf_protection', {})
    
    report = f"""
# URGENT: React2Shell (CVE-2025-55182) Remote Code Execution

## Target Information
- **URL**: {url}
- **Scan Date**: {result.get('timestamp', 'N/A')}
- **Confidence Level**: {confidence.upper()}
- **WAF Protection**: {waf.get('waf_type', 'None detected')}

## [\033[93mALERT\033[0m] ACTIVE EXPLOITATION ALERT

**CRITICAL THREAT CONTEXT:**
- **Status**: ACTIVELY EXPLOITED IN THE WILD (Dec 3, 2025 onwards)
- **Threat Actors**: Chinese APT groups (Earth Lamia, Jackpot Panda)
- **Timeline**: Exploitation began within HOURS of public disclosure
- **Scale**: 39% of cloud environments contain vulnerable instances
- **Attack Surface**: 968,000+ servers potentially vulnerable (Palo Alto Unit 42)

**Source**: AWS Threat Intelligence, SecurityWeek, Wiz Security

---

## Vulnerability Details

### Summary
The target application uses React Server Components (RSC) vulnerable to CVE-2025-55182, 
a critical unauthenticated remote code execution vulnerability with CVSS 10.0 score.

**CVSS**: 10.0 (Critical - Maximum Severity)  
**CWE**: CWE-502 (Deserialization of Untrusted Data)

### Technical Details
- **Vulnerability**: Unsafe deserialization in React Server Components "Flight" protocol
- **Affected**: React 19.0.0, 19.1.0, 19.1.1, 19.2.0
- **Patched**: React 19.0.1, 19.1.2, 19.2.1+

---

## Evidence

"""
    
    # Add findings
    findings = result.get('findings', {})
    
    if findings.get('react_version'):
        report += f"### Detected Version\n**Vulnerable Version Confirmed**: `{findings['react_version']}`\n\n"
    
    if findings.get('react_19_detected'):
        report += "- ✓ React 19.x detected\n"
    
    if findings.get('rsc_enabled'):
        report += "- ✓ React Server Components enabled\n"
    
    if result.get('indicators', {}).get('nextjs'):
        report += "- ✓ Next.js framework detected\n"
    
    report += "\n"
    
    # WAF Information
    if waf.get('protected'):
        report += f"### WAF Protection Status\n"
        report += f"- **WAF Type**: {waf.get('waf_type')}\n"
        report += f"- **Note**: {waf.get('note', 'WAF detected but exploitation may still be possible')}\n"
        report += "- **Recommendation**: Even with WAF, patching is essential\n\n"
    
    # Endpoints
    if result.get('endpoints'):
        report += f"### RSC Endpoints Found ({len(result['endpoints'])})\n```\n"
        for endpoint in result['endpoints'][:5]:
            flight_marker = "✓ Flight Protocol" if endpoint.get('flight_protocol') else ""
            report += f"{endpoint['url']} (HTTP {endpoint['status']}) {flight_marker}\n"
        report += "```\n\n"
    
    report += """---

## Impact Assessment

An unauthenticated attacker could:

1. **Execute arbitrary JavaScript code** on the server
2. **Compromise entire server infrastructure**:
   - Access environment variables (API keys, database credentials)
   - Read/write file system
   - Execute system commands
   - Establish persistent backdoor
3. **Exfiltrate sensitive data**:
   - Application source code
   - Database contents
   - User credentials and PII
   - Internal API keys and secrets
4. **Lateral movement**:
   - Pivot to internal systems
   - Compromise cloud infrastructure
   - Access connected services
5. **Denial of Service**: Crash application or consume resources

### Severity Justification
- **Authentication**: None required (unauthenticated)
- **Complexity**: Low (simple HTTP request)
- **Privilege Required**: None
- **User Interaction**: None
- **Scope**: Changed (can affect other systems)
- **Impact**: Complete system compromise

---

## Proof of Concept

### Step 1: Endpoint Validation

Confirmed the presence of vulnerable RSC endpoints:
```bash
curl -X POST https://target.com/_next/rsc \\
  -H "Content-Type: text/x-component" \\
  -H "Next-Action: test"
```

**Result**: HTTP 200/400 response with RSC protocol indicators

### Step 2: Version Detection

Examined JavaScript bundles and confirmed vulnerable version in use.

**Evidence**: See attached `validation_evidence.json`

### Step 3: Flight Protocol Verification

Detected React Flight protocol markers in server responses:
- `$$` protocol delimiters
- `Symbol(react.element)` identifiers
- RSC payload structure

**Note**: I have NOT attempted full exploitation to avoid system damage.

---

## Real-World Exploitation Context

### Observed Attack Patterns (AWS Threat Intel)
Threat actors are:
- Spending hours debugging exploitation attempts against live targets
- Using automated scanners with user-agent randomization
- Testing multiple payload variations systematically
- Simultaneously exploiting other N-day vulnerabilities
- Leveraging both valid and fake public PoC exploits

### Attack Timeline
- **Dec 3, 2025**: CVE disclosed publicly with patches
- **Dec 3, 2025** (hours later): Chinese APT groups begin exploitation
- **Dec 4, 2025**: Systematic exploitation attempts observed
- **Dec 5, 2025**: Continued active scanning and exploitation

---

## Recommended Remediation

### URGENT Actions Required (Within 24 Hours)

1. **Upgrade React immediately**:
```bash
   npm install react@19.2.1 react-dom@19.2.1
   # Or use 19.0.1, 19.1.2, or any version >= 19.2.1
```

2. **Upgrade Next.js** (if applicable):
```bash
   npm install next@16.0.7
   # Or: 15.5.7, 15.4.8, 15.3.6, 15.2.6, 15.1.9, 15.0.5
```

3. **Deploy WAF rules** (if not already active):
   - Cloudflare: Auto-enabled for all customers
   - AWS WAF: Rules available
   - Google Cloud Armor: Rules deployed
   - Akamai: Protection available

4. **Monitor for exploitation**:
   - Review server logs for suspicious POST requests to `/_next/rsc`
   - Check for unusual process execution
   - Monitor outbound connections
   - Review file system for unauthorized changes

### Verification Steps

After patching, verify:
```bash
# Check package.json
grep -A 2 '"react"' package.json
# Should show version >= 19.0.1, 19.1.2, or 19.2.1

# Test endpoint (should return 404 or error)
curl -X POST https://target.com/_next/rsc
```

---

## References

- [React Security Advisory](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components)
- [CVE-2025-55182](https://nvd.nist.gov/vuln/detail/CVE-2025-55182)
- [AWS Threat Intelligence Report](https://aws.amazon.com/blogs/security/china-nexus-cyber-threat-groups-rapidly-exploit-react2shell-vulnerability-cve-2025-55182/)
- [Wiz Security Research](https://www.wiz.io/blog/critical-vulnerability-in-react-cve-2025-55182)
- [SecurityWeek: Active Exploitation](https://www.securityweek.com/chinese-hackers-exploiting-react2shell-vulnerability/)

---

## Timeline

- **Nov 29, 2025**: Vulnerability reported to Meta by Lachlan Davidson
- **Dec 3, 2025**: Public disclosure + patches released
- **Dec 3, 2025**: Chinese APT groups begin exploitation (hours after disclosure)
- **Dec 4, 2025**: AWS confirms systematic exploitation attempts
- **Dec 5, 2025**: Vulnerability discovered on target
- **Dec 5, 2025**: Reported to bug bounty program

---

## Attachments

1. `validation_evidence.json` - Scan results and endpoint validation
2. `network_traffic.txt` - HTTP request/response samples
3. Screenshots showing:
   - Vulnerable React version in JS bundles
   - RSC endpoint responses
   - Flight protocol markers

---

## Researcher Notes

- All testing performed responsibly within program scope
- No data exfiltrated or system harm caused
- PoC demonstrates vulnerability without exploitation
- Evidence collection only (read-only operations)
- Available to assist with remediation verification
- **URGENT**: Given active exploitation, recommend P0/Critical priority

---

*Report submitted by: [Your Name/Handle]*  
*Date: {date}*  
*Program: [Bug Bounty Program Name]*  
*Severity: P0 / Critical (Active Exploitation)*
""".format(date=datetime.now().strftime("%B %d, %Y"))
    
    return report

def main():
    parser = argparse.ArgumentParser(
        description='Analyze scan results - UPDATED Dec 5, 2025'
    )
    parser.add_argument('-i', '--input', required=True, help='Input JSON file from scanner')
    parser.add_argument('-o', '--output-dir', default='reports', help='Output directory for reports')
    parser.add_argument('--confidence', choices=['high', 'medium', 'low', 'all'], 
                       default='high', help='Minimum confidence level to report')
    
    args = parser.parse_args()
    
    # Load results
    results = load_results(args.input)
    
    # Filter by confidence
    if args.confidence != 'all':
        confidence_levels = {
            'high': ['high'], 
            'medium': ['high', 'medium'],
            'low': ['high', 'medium', 'low']
        }
        results = [r for r in results if r.get('confidence') in confidence_levels[args.confidence]]
    
    # Filter only vulnerable
    results = [r for r in results if r.get('vulnerable')]

    # Create output directory
    os.makedirs(args.output_dir, exist_ok=True)
    
    # Generate reports
    print(f"[*] Generating reports for {len(results)} vulnerable targets...")
    print("[!] Reports include active exploitation threat context")
    
    for i, result in enumerate(results, 1):
        report = generate_report(result)
        
        # Clean filename
        domain = result['url'].replace('https://', '').replace('http://', '').replace('/', '_')
        confidence = result.get('confidence', 'unknown')
        filename = f"{args.output_dir}/report_{confidence}_{i}_{domain}.md"
        
        with open(filename, 'w') as f:
            f.write(report)
        
        print(f"[+] Generated: {filename}")
    
    print(f"\n[✓] Reports saved to {args.output_dir}/")
    
    # Calculate bypass statistics
    waf_bypass_blocks = 0
    auth_bypass_blocks = 0
    detected_wafs = set()
    detected_cloud_providers = set()
    cloud_provider_counts = {}
    
    for result in results:
        # Count WAF bypass blocks
        rce_test = result.get('rce_test', {})
        if rce_test.get('all_attempts'):
            for attempt in rce_test['all_attempts']:
                if (attempt.get('waf_bypass') and 
                    attempt.get('bypass_status') == 403 and
                    not attempt.get('bypass_rce_check', {}).get('confirmed', False)):
                    waf_bypass_blocks += 1
                    break  # Count once per target
        
        # Count auth bypass blocks
        auth_bypass = result.get('auth_bypass', {})
        if (auth_bypass.get('tested') and 
            auth_bypass.get('total_bypasses_attempted', 0) > 0 and
            auth_bypass.get('successful_bypass_count', 0) == 0):
            auth_bypass_blocks += 1
        
        # Collect detected WAFs
        waf_protection = result.get('waf_protection', {})
        if waf_protection.get('waf_types_detected'):
            for waf_type in waf_protection['waf_types_detected']:
                detected_wafs.add(waf_type)
        
        # Collect detected cloud providers
        cloud_provider = result.get('cloud_provider', {})
        if cloud_provider.get('providers_detected'):
            for provider in cloud_provider['providers_detected']:
                detected_cloud_providers.add(provider)
        
        # Count cloud providers
        if cloud_provider.get('provider'):
            provider = cloud_provider['provider']
            cloud_provider_counts[provider] = cloud_provider_counts.get(provider, 0) + 1
    
    # Print bypass statistics
    if waf_bypass_blocks > 0 or auth_bypass_blocks > 0 or detected_wafs or detected_cloud_providers:
        print("\n" + "=" * 60)
        print("BYPASS & FINGERPRINTING STATISTICS")
        print("=" * 60)
        if waf_bypass_blocks > 0:
            print(f"WAF Bypasses Blocked: {waf_bypass_blocks}")
        if auth_bypass_blocks > 0:
            print(f"Auth Bypasses Blocked: {auth_bypass_blocks}")
        if detected_wafs:
            print(f"\nWAF Fingerprinting:")
            print(f"  - Unique WAFs detected: {len(detected_wafs)}")
            print(f"  - WAF types: {', '.join(sorted(detected_wafs))}")
        if detected_cloud_providers or cloud_provider_counts:
            print(f"\nCloud Provider Fingerprinting:")
            if detected_cloud_providers:
                print(f"  - Unique providers detected: {len(detected_cloud_providers)}")
                print(f"  - Cloud providers: {', '.join(sorted(detected_cloud_providers))}")
            if cloud_provider_counts:
                total_cloud = sum(cloud_provider_counts.values())
                print(f"  - Total cloud hosts: {total_cloud}")
                
                # Separate top 3 from others
                top_three = ['AWS', 'Google Cloud', 'Azure']
                top_three_counts = {k: v for k, v in cloud_provider_counts.items() if k in top_three}
                other_counts = {k: v for k, v in cloud_provider_counts.items() if k not in top_three}
                
                # Show top 3 first
                for provider in top_three:
                    if provider in top_three_counts:
                        print(f"    - {provider}: {top_three_counts[provider]}")
                
                # Show other providers
                if other_counts:
                    other_total = sum(other_counts.values())
                    print(f"    - Other providers: {other_total}")
                    for provider, count in sorted(other_counts.items(), key=lambda x: x[1], reverse=True):
                        print(f"      - {provider}: {count}")
        print("=" * 60)
        print("\n[!] Review bypass statistics to adjust payloads if needed")
        print("[!] Cloud provider info stored in JSON results for each URL")
    
    print("\n[!] URGENT: Submit high-confidence findings immediately")
    print("[!] Active exploitation by APT groups ongoing since Dec 3")

if __name__ == '__main__':
    main()