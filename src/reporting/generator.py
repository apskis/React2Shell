"""
Report generator for React2Shell scanner
Generates bug bounty reports from scan results

Supports AI-enhanced reports using Anthropic Claude API for:
- Dynamic executive summaries
- Tailored reproduction steps
- Context-aware impact analysis
"""

import os
from datetime import datetime
from typing import Dict, List, Optional

from .ai_enhancer import AIReportEnhancer


class ReportGenerator:
    """
    Generates bug bounty reports from scan results.

    Supports two modes:
    - Static: Uses predefined templates (default, no API key needed)
    - AI-Enhanced: Uses Claude API for dynamic, context-aware reports

    Usage:
        # Static mode (default)
        generator = ReportGenerator()

        # AI-enhanced mode
        generator = ReportGenerator(use_ai=True)
        # Requires ANTHROPIC_API_KEY environment variable

        report = generator.generate_report(scan_result)
    """

    def __init__(
        self,
        use_ai: bool = False,
        api_key: Optional[str] = None,
        researcher: Optional[str] = None
    ):
        """
        Initialize report generator.

        Args:
            use_ai: Enable AI-enhanced reports (requires Anthropic API key)
            api_key: Anthropic API key (or set ANTHROPIC_API_KEY env var)
            researcher: Bug bounty researcher handle for reports
        """
        self.use_ai = use_ai
        self.researcher = researcher or os.environ.get('RESEARCHER_HANDLE', 'Security Researcher')
        self.ai_enhancer: Optional[AIReportEnhancer] = None

        if use_ai:
            self.ai_enhancer = AIReportEnhancer(api_key=api_key)
            if not self.ai_enhancer.is_available:
                print("[WARN] AI enhancement requested but unavailable. Using static reports.")
                print("[INFO] Set ANTHROPIC_API_KEY or install: pip install anthropic")
                self.use_ai = False

    def generate_report(self, result: Dict, force_static: bool = False) -> str:
        """
        Generate bug bounty report for a single target

        Args:
            result: Scan result dictionary
            force_static: Force static template even if AI is enabled

        Returns:
            Markdown report string
        """
        # Try AI-enhanced report first if enabled
        if self.use_ai and self.ai_enhancer and not force_static:
            ai_report = self.ai_enhancer.generate_enhanced_report(result)
            if ai_report:
                return ai_report
            # Fall back to static if AI fails
            print("[INFO] AI report generation failed, using static template")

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

## [ALERT] ACTIVE EXPLOITATION ALERT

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

---

## Remediation

### Immediate Actions (Priority 1)

1. **Upgrade React immediately**:
   ```bash
   npm install react@latest react-server-dom-webpack@latest
   ```
   - Minimum: React 19.0.1, 19.1.2, or 19.2.1+
   - Recommended: Latest stable version

2. **Verify upgrade**:
   ```bash
   npm list react react-server-dom-webpack
   ```

3. **Review and restrict RSC endpoints**:
   - Implement authentication/authorization
   - Add rate limiting
   - Monitor for suspicious activity

### Long-term Security (Priority 2)

1. **Implement WAF rules** (if not already present)
2. **Enable security monitoring** for RSC endpoints
3. **Regular security audits** of React/Next.js dependencies
4. **Consider disabling RSC** if not required

---

## References

- React Security Advisory: https://react.dev/security
- CVE-2025-55182: React Server Components RCE
- NVD Entry: (when available)
- Technical Analysis: [Link to detailed technical writeup]

---

## Contact

Reported by: Security Researcher  
Date: {date}

**Please acknowledge receipt and provide timeline for remediation.**

Thank you for your attention to this critical security issue.
""".format(date=datetime.now().strftime("%B %d, %Y"))
        
        return report
    
    def generate_summary(self, results: List[Dict], force_static: bool = False) -> str:
        """
        Generate summary report for multiple results

        Args:
            results: List of scan result dictionaries
            force_static: Force static template even if AI is enabled

        Returns:
            Summary report string
        """
        # For multiple results, we use static summary but can enhance individual reports
        vulnerable = [r for r in results if r.get('vulnerable')]
        high_confidence = [r for r in vulnerable if r.get('confidence') == 'high']
        rce_confirmed = [r for r in results if r.get('rce_confirmed')]
        
        summary = f"""
# React2Shell Scan Summary

**Scan Date**: {datetime.now().strftime("%B %d, %Y")}
**Total Targets**: {len(results)}
**Vulnerable Targets**: {len(vulnerable)}
**High Confidence**: {len(high_confidence)}
**RCE Confirmed**: {len(rce_confirmed)}

## Vulnerable Targets

"""
        
        for result in vulnerable:
            summary += f"- **{result['url']}** (Confidence: {result.get('confidence', 'unknown')})\n"
            if result.get('confidence_score'):
                summary += f"  - Score: {result['confidence_score']}/100\n"
            if result.get('waf_protection', {}).get('protected'):
                summary += f"  - WAF: {result['waf_protection'].get('waf_type')}\n"
        
        return summary

