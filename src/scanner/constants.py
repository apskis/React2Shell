"""
Constants for React2Shell scanner
"""

import re

# Internal domain patterns to skip (saves bandwidth on unreachable hosts)
INTERNAL_DOMAIN_PATTERNS = [
    r'\.test\.',           # .test.company.com
    r'\.internal\.',       # .internal.company.com
    r'\.corp\.',           # .corp.company.com
    r'\.local\.',          # .local.company.com
    r'\.dev\.',            # .dev.company.com (often internal)
    r'\.staging\.',        # .staging.company.com
    r'\.stage\.',          # .stage.company.com
    r'\.uat\.',            # .uat.company.com
    r'\.qa\.',             # .qa.company.com
    r'\.preprod\.',        # .preprod.company.com
    r'-test\.',            # app-test.company.com
    r'-dev\.',             # app-dev.company.com
    r'-staging\.',         # app-staging.company.com
    r'-internal\.',        # app-internal.company.com
    r'\.localhost',         # anything.localhost
    r'\.localdomain',      # anything.localdomain
]

# Flight protocol patterns for detecting RSC responses
FLIGHT_PROTOCOL_PATTERNS = {
    r'\$L\d+': 'Lazy component reference',
    r'\$T\d+': 'Template reference',
    r'\["\$","': 'Stream format start',
    r'"createFromFetch"': 'Client deserializer',
    r'react-server-dom': 'RSC DOM package',
    r'\$undefined': 'Undefined marker',
    r'\$Sreact': 'React symbol',
    r'Symbol\(react': 'React symbol ref',
    r'react\.element': 'React element marker',
    r'react\.suspense': 'React suspense marker',
}

# RSC endpoint patterns (expanded list)
RSC_ENDPOINTS = [
    # Standard Next.js RSC endpoints
    '/_next/rsc',
    '/api/__nextjs_action',
    '/_next/data/development/index.json',
    '/_next/data/production/index.json',
    '/actions',
    '/_next/data',
    # Additional RSC endpoints
    '/_rsc',
    '/rsc',
    '/__rsc__',
    '/actions/rsc',
    '/.next/server-reference-manifest.json',
    '/_next/static/chunks/app-pages-manifest.json',
    '/api/trpc',  # tRPC sometimes uses RSC
    # Server Actions endpoints
    '/api/action',
    '/_next/server-action',
    '/api/rsc',
    '/api/invoke',
    '/server',
]

# Vulnerable React versions
VULNERABLE_REACT_VERSIONS = [
    '19.0.0',
    '19.1.0',
    '19.1.1',
    '19.2.0',
]

# RSC framework detection patterns
RSC_FRAMEWORK_PATTERNS = {
    'React Router RSC': [r'@react-router|react-router.*rsc|react-router.*server'],
    'Vite RSC Plugin': [r'@vitejs/plugin-rsc|vite.*rsc'],
    'Parcel RSC Plugin': [r'@parcel/rsc|parcel.*rsc'],
    'RedwoodSDK': [r'rwsdk|@redwoodjs|redwood.*sdk'],
    'Waku': [r'waku|@waku'],
}

