"""
AI-enhanced report generation using Anthropic Claude API.

Generates professional bug bounty reports with:
- Executive summary
- Business impact analysis
- Clear manual reproduction steps
- Tailored remediation guidance
"""

import os
import json
from typing import Dict, Optional, Any
from datetime import datetime


class AIReportEnhancer:
    """
    Enhances vulnerability reports using Claude AI.

    Generates professional bug bounty reports following best practices:
    - Clear title and severity
    - Business impact explanation
    - Step-by-step reproduction
    - Evidence and proof
    - Remediation guidance
    """

    # Claude model to use
    DEFAULT_MODEL = "claude-sonnet-4-20250514"

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        max_tokens: int = 4096
    ):
        """
        Initialize AI enhancer.

        Args:
            api_key: Anthropic API key (or ANTHROPIC_API_KEY env var)
            model: Claude model to use (default: claude-sonnet-4-20250514)
            max_tokens: Maximum tokens for response
        """
        self.api_key = api_key or os.environ.get('ANTHROPIC_API_KEY')
        self.model = model or self.DEFAULT_MODEL
        self.max_tokens = max_tokens
        self._client = None

        if self.api_key:
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=self.api_key)
            except ImportError:
                print("[WARN] anthropic package not installed. Run: pip install anthropic")
                self._client = None

    @property
    def is_available(self) -> bool:
        """Check if AI enhancement is available."""
        return self._client is not None

    def generate_enhanced_report(self, scan_result: Dict) -> Optional[str]:
        """
        Generate AI-enhanced bug bounty report.

        Args:
            scan_result: Scan result dictionary from ReactScanner

        Returns:
            Enhanced markdown report or None if AI unavailable
        """
        if not self.is_available:
            return None

        # Build the prompt with scan data
        prompt = self._build_report_prompt(scan_result)

        try:
            message = self._client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                messages=[
                    {"role": "user", "content": prompt}
                ]
            )

            # Extract text from response
            if message.content and len(message.content) > 0:
                return message.content[0].text

            return None

        except Exception as e:
            print(f"[WARN] AI report generation failed: {str(e)[:100]}")
            return None

    def generate_executive_summary(self, scan_result: Dict) -> Optional[str]:
        """
        Generate executive summary for non-technical stakeholders.

        Args:
            scan_result: Scan result dictionary

        Returns:
            Executive summary text or None
        """
        if not self.is_available:
            return None

        prompt = self._build_executive_summary_prompt(scan_result)

        try:
            message = self._client.messages.create(
                model=self.model,
                max_tokens=1024,
                messages=[
                    {"role": "user", "content": prompt}
                ]
            )

            if message.content and len(message.content) > 0:
                return message.content[0].text

            return None

        except Exception as e:
            print(f"[WARN] Executive summary generation failed: {str(e)[:100]}")
            return None

    def generate_reproduction_steps(self, scan_result: Dict) -> Optional[str]:
        """
        Generate detailed manual reproduction steps.

        Args:
            scan_result: Scan result dictionary

        Returns:
            Reproduction steps markdown or None
        """
        if not self.is_available:
            return None

        prompt = self._build_reproduction_prompt(scan_result)

        try:
            message = self._client.messages.create(
                model=self.model,
                max_tokens=2048,
                messages=[
                    {"role": "user", "content": prompt}
                ]
            )

            if message.content and len(message.content) > 0:
                return message.content[0].text

            return None

        except Exception as e:
            print(f"[WARN] Reproduction steps generation failed: {str(e)[:100]}")
            return None

    def _build_report_prompt(self, scan_result: Dict) -> str:
        """Build the full report generation prompt."""

        # Serialize scan result for context (limit size)
        scan_json = json.dumps(scan_result, indent=2, default=str)
        if len(scan_json) > 8000:
            # Truncate large results
            scan_json = scan_json[:8000] + "\n... (truncated)"

        return f"""You are a professional security researcher writing a bug bounty report for CVE-2025-55182 (React Server Components Remote Code Execution).

Generate a professional bug bounty report in Markdown format based on the following scan results. Follow bug bounty best practices:

## SCAN RESULTS:
```json
{scan_json}
```

## REPORT REQUIREMENTS:

1. **Title**: Clear, descriptive title with severity (Critical/High/Medium/Low)

2. **Summary** (2-3 sentences): What the vulnerability is and why it matters to the business

3. **Severity Justification**:
   - CVSS score explanation
   - Business impact (data breach, system compromise, etc.)
   - Attack complexity and requirements

4. **Affected Component**:
   - Specific URL(s) and endpoint(s)
   - Affected software versions detected
   - Technology stack identified

5. **Step-by-Step Reproduction** (CRITICAL - must be manually reproducible):
   - Number each step clearly
   - Include exact curl commands or HTTP requests
   - Specify headers, payloads, and expected responses
   - Include screenshots placeholders where relevant
   - A developer should be able to follow these steps exactly

6. **Proof of Concept**:
   - Safe PoC that demonstrates the vulnerability
   - Expected vs actual behavior
   - Evidence from scan (endpoints found, versions detected)

7. **Impact Analysis**:
   - What an attacker could achieve
   - Worst-case scenario
   - Data at risk
   - Lateral movement potential

8. **Remediation**:
   - Immediate mitigation steps
   - Long-term fix (version upgrades)
   - Verification steps after fix

9. **References**:
   - CVE links
   - Vendor advisories
   - Technical resources

Format the report professionally with proper Markdown headers, code blocks, and bullet points.
Make reproduction steps extremely clear - assume the reader will follow them exactly.
Focus on IMPACT - explain why this matters to the business.
Current date: {datetime.now().strftime("%B %d, %Y")}"""

    def _build_executive_summary_prompt(self, scan_result: Dict) -> str:
        """Build prompt for executive summary."""

        url = scan_result.get('url', 'Unknown')
        confidence = scan_result.get('confidence', 'unknown')
        score = scan_result.get('confidence_score', 0)
        rce_confirmed = scan_result.get('rce_confirmed', False)

        return f"""Write a 3-4 sentence executive summary for non-technical leadership about this security finding:

- Target: {url}
- Vulnerability: CVE-2025-55182 (React Server Components RCE)
- Severity: Critical (CVSS 10.0)
- Confidence: {confidence} ({score}/100)
- RCE Confirmed: {rce_confirmed}

The summary should:
1. Explain the risk in business terms (not technical jargon)
2. State the potential business impact (data breach, downtime, reputation)
3. Indicate urgency of remediation
4. Be understandable by a non-technical executive

Keep it concise and impactful."""

    def _build_reproduction_prompt(self, scan_result: Dict) -> str:
        """Build prompt for reproduction steps."""

        url = scan_result.get('url', 'Unknown')
        endpoints = scan_result.get('endpoints', [])
        findings = scan_result.get('findings', {})
        rce_test = scan_result.get('rce_test', {})

        endpoints_info = ""
        if endpoints:
            endpoints_info = "\n".join([
                f"- {e.get('url', 'N/A')} (HTTP {e.get('status', 'N/A')}, Flight: {e.get('flight_protocol', False)})"
                for e in endpoints[:5]
            ])

        return f"""Generate detailed step-by-step manual reproduction instructions for CVE-2025-55182 on this target:

TARGET INFORMATION:
- URL: {url}
- RSC Endpoints Found:
{endpoints_info if endpoints_info else "  (none detected)"}
- React Version: {findings.get('react_version', 'Unknown')}
- RCE Test Results: {json.dumps(rce_test, default=str)[:500]}

REQUIREMENTS:
1. Number each step (Step 1, Step 2, etc.)
2. Include exact curl commands with all headers
3. Explain what each step does and what to look for
4. Include expected successful and failed responses
5. Add "Note:" sections for common issues
6. Make it reproducible by someone unfamiliar with the vulnerability

Focus on:
- Confirming RSC endpoint exists
- Detecting vulnerable version
- Safe proof of concept (math calculation, NOT malicious payload)
- Verifying the response contains expected output

Format in Markdown with code blocks for commands."""

    def generate_post_scan_analysis(
        self,
        scan_results: list[Dict],
        summary_stats: Optional[Dict] = None
    ) -> Optional[str]:
        """
        Generate comprehensive post-scan analysis with testing recommendations.
        
        Provides:
        - Explanation of findings
        - Manual testing suggestions
        - Deeper testing recommendations for specific endpoints
        - CVE-specific testing guidance with free tools
        
        Args:
            scan_results: List of scan result dictionaries
            summary_stats: Optional summary statistics dict
            
        Returns:
            Analysis markdown or None if AI unavailable
        """
        if not self.is_available:
            return None
        
        prompt = self._build_post_scan_analysis_prompt(scan_results, summary_stats)
        
        try:
            message = self._client.messages.create(
                model=self.model,
                max_tokens=8192,  # Larger for comprehensive analysis
                messages=[
                    {"role": "user", "content": prompt}
                ]
            )
            
            if message.content and len(message.content) > 0:
                return message.content[0].text
                
            return None
            
        except Exception as e:
            print(f"[WARN] Post-scan analysis generation failed: {str(e)[:100]}")
            return None
    
    def _build_post_scan_analysis_prompt(
        self,
        scan_results: list[Dict],
        summary_stats: Optional[Dict] = None
    ) -> str:
        """Build prompt for comprehensive post-scan analysis."""
        
        # Filter to vulnerable sites
        vulnerable_sites = [r for r in scan_results if r.get('vulnerable', False)]
        rce_confirmed = [r for r in vulnerable_sites if r.get('rce_confirmed', False)]
        indicator_only = [r for r in vulnerable_sites if not r.get('rce_confirmed', False)]
        
        # Extract key information
        sites_summary = []
        for site in vulnerable_sites[:10]:  # Limit to first 10 for prompt size
            url = site.get('url', 'Unknown')
            confidence = site.get('confidence', 'unknown')
            score = site.get('confidence_score', 0)
            rce_conf = site.get('rce_confirmed', False)
            endpoints = site.get('endpoints', [])
            findings = site.get('findings', {})
            cves = site.get('correlated_cves', [])
            assessment = site.get('assessment_reason', '')
            score_factors = site.get('score_factors', [])
            
            sites_summary.append({
                'url': url,
                'confidence': confidence,
                'score': score,
                'rce_confirmed': rce_conf,
                'endpoint_count': len(endpoints),
                'react_version': findings.get('react_version') or 'Unknown',
                'cves': [c.get('id', '') for c in cves[:3]],
                'assessment': assessment,
                'key_factors': score_factors[:3]
            })
        
        # Build CVE list
        all_cves = set()
        for site in vulnerable_sites:
            for cve in site.get('correlated_cves', []):
                all_cves.add(cve.get('id', ''))
        
        stats_text = ""
        if summary_stats:
            stats_text = f"""
## SCAN STATISTICS:
- Total targets scanned: {summary_stats.get('total_targets', 'N/A')}
- Vulnerable sites: {summary_stats.get('vulnerable_count', 0)}
- RCE confirmed: {summary_stats.get('rce_confirmed_count', 0)}
- Indicator-based: {summary_stats.get('indicator_count', 0)}
- Related CVEs found: {summary_stats.get('cve_count', 0)}
"""
        
        sites_json = json.dumps(sites_summary, indent=2, default=str)
        
        return f"""You are an expert security researcher analyzing React2Shell scan results for CVE-2025-55182 (React Server Components RCE).

Analyze the scan results and provide a comprehensive post-scan analysis with actionable recommendations.

{stats_text}

## VULNERABLE SITES DETECTED:
```json
{sites_json}
```

## ALL RELATED CVEs FOUND:
{', '.join(sorted(all_cves)) if all_cves else 'None (CVE-2025-55182 only)'}

## ANALYSIS REQUIREMENTS:

Provide a comprehensive analysis in Markdown format covering:

### 1. FINDINGS EXPLANATION
- Explain what the scanner found and why it matters
- Break down the confidence scores and what they mean
- Distinguish between RCE-confirmed vs indicator-based findings
- Explain the significance of detected endpoints, versions, and frameworks

### 2. MANUAL TESTING RECOMMENDATIONS
For each vulnerable site, provide:
- **Step-by-step manual verification** using curl/browser
- **Specific endpoints to test** (prioritize the most promising ones)
- **What to look for** in responses (headers, content, status codes)
- **Safe proof-of-concept** commands (math calculations, NOT malicious payloads)
- **Common false positives** and how to rule them out

### 3. DEEPER TESTING GUIDANCE
For sites with high confidence scores or interesting indicators:
- **Specific endpoints** that warrant deeper investigation
- **Testing techniques** for each endpoint type (RSC, Server Actions, etc.)
- **Progressive testing approach** (start safe, escalate carefully)
- **What additional information** to gather (headers, response timing, error messages)
- **Authentication bypass techniques** if applicable

### 4. CVE-SPECIFIC TESTING GUIDANCE
For each CVE found (including CVE-2025-55182 and any correlated CVEs):
- **Free/open-source tools** to test the CVE (e.g., Burp Suite Community, OWASP ZAP, Nuclei, custom scripts)
- **Specific test commands** or payloads (safe, non-destructive)
- **How to verify** the vulnerability exists
- **Exploitation complexity** and prerequisites
- **References** to public PoCs or advisories

### 5. PRIORITIZATION
- Rank sites by **exploitation likelihood** (highest first)
- Identify **low-hanging fruit** vs **requires more work**
- Suggest which sites to **test first** based on indicators

### 6. TOOLS AND RESOURCES
List free tools that can help with:
- **Manual testing**: curl, Burp Suite Community, OWASP ZAP, Postman
- **Payload generation**: Custom scripts, online generators
- **Response analysis**: jq, grep, browser DevTools
- **Network analysis**: Wireshark, tcpdump
- **CVE-specific scanners**: Nuclei, custom templates

### 7. NEXT STEPS
- **Immediate actions** to take
- **Information gathering** before exploitation attempts
- **Documentation** to prepare
- **When to escalate** to more advanced techniques

## FORMATTING:
- Use clear Markdown headers (##, ###)
- Include code blocks for all commands
- Use bullet points for lists
- Bold important warnings or notes
- Include "⚠️" for warnings, "✅" for confirmed findings, "🔍" for investigation needed

## IMPORTANT:
- Focus on **actionable, practical guidance**
- Recommend **free/open-source tools** only
- Emphasize **safe testing** (no destructive payloads)
- Be specific with **exact commands and endpoints**
- Explain **why** each recommendation matters

Current date: {datetime.now().strftime("%B %d, %Y")}"""


class AIReportError(Exception):
    """Exception raised for AI report generation errors."""
    pass
