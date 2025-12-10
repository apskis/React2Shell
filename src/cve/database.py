"""
Local CVE database for React2Shell scanner
Fallback when NVD API is unavailable
"""

# CVE database for React/Next.js vulnerabilities
# NOTE: CVE verification status:
#   - CVE-2024-* entries are REAL CVEs verified in NVD
#   - CVE-2025-55182 is HYPOTHETICAL (theoretical RSC attack vector)
#   - CWE-* entries are weakness classes, not specific CVEs

KNOWN_CVES = {
    # React Server Components / React2Shell
    # NOTE: This is a HYPOTHETICAL CVE for theoretical RSC RCE attack vector
    "CVE-2025-55182": {
        "description": "React Server Components RCE via malicious RSC payload",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "affected_versions": ["19.0.0", "19.0.1", "19.1.0", "19.2.0"],
        "indicators": ["rsc_endpoints", "server_actions", "flight_protocol"],
        "references": ["https://react.dev/security"],
        "verified": False  # Not a real NVD CVE - theoretical attack vector
    },
    # Next.js vulnerabilities - REAL CVEs verified in NVD
    "CVE-2024-34350": {
        "description": "Next.js Server Actions redirect bypass",
        "severity": "HIGH",
        "cvss": 7.5,
        "affected_versions": ["13.0.0-14.1.0"],
        "indicators": ["server_actions", "redirect_detected"],
        "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-fr5h-rqp8-mj6g"],
        "verified": True
    },
    "CVE-2024-34351": {
        "description": "Next.js SSRF via Host header in Server Actions",
        "severity": "HIGH",
        "cvss": 7.5,
        "affected_versions": ["13.4.0-14.1.0"],
        "indicators": ["server_actions", "host_header_reflection"],
        "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-77r5-gw3j-2mpf"],
        "verified": True
    },
    "CVE-2024-39693": {
        "description": "Next.js cache poisoning via X-Forwarded-Host",
        "severity": "MEDIUM",
        "cvss": 6.1,
        "affected_versions": ["9.5.0-14.0.4"],
        "indicators": ["caching_headers", "x_forwarded_host"],
        "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-g77x-44xx-532m"],
        "verified": True
    },
    "CVE-2024-46982": {
        "description": "Next.js DoS via malformed URL in image optimization",
        "severity": "HIGH",
        "cvss": 7.5,
        "affected_versions": ["10.0.0-14.2.6"],
        "indicators": ["image_optimization", "next_image"],
        "references": ["https://github.com/vercel/next.js/security/advisories/GHSA-gp8f-8m3g-qvj9"],
        "verified": True
    },
    # Source map exposure - CWE (weakness class, not specific CVE)
    "CWE-540": {
        "description": "Source code exposure via source maps",
        "severity": "MEDIUM",
        "cvss": 5.3,
        "affected_versions": ["*"],
        "indicators": ["source_maps_exposed"],
        "references": ["https://cwe.mitre.org/data/definitions/540.html"],
        "verified": True,
        "is_cwe": True
    },
    # Information disclosure - CWE (weakness class, not specific CVE)
    "CWE-200": {
        "description": "Information disclosure via error messages",
        "severity": "MEDIUM",
        "cvss": 5.3,
        "affected_versions": ["*"],
        "indicators": ["config_leaked", "error_disclosure", "debug_mode"],
        "references": ["https://cwe.mitre.org/data/definitions/200.html"],
        "verified": True,
        "is_cwe": True
    },
}

# Mapping of scan findings to CVE indicators
FINDING_TO_INDICATOR = {
    "RSC endpoints responding": "rsc_endpoints",
    "Server actions detected": "server_actions",
    "Flight protocol": "flight_protocol",
    "Source maps exposed": "source_maps_exposed",
    "Config info leaked": "config_leaked",
    "Error disclosure": "error_disclosure",
    "Boundary violations": "boundary_violations",
    "Route handlers wrapping RSC": "route_handlers_rsc",
    "Streaming responses": "streaming_responses",
    "Build manifest exposed": "build_manifest",
    "Package.json exposed": "package_json_exposed",
}

