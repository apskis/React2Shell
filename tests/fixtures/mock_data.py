"""
Mock data for testing
"""

# Mock scan result for testing
MOCK_SCAN_RESULT = {
    'url': 'https://example.com',
    'vulnerable': True,
    'confidence': 'high',
    'confidence_score': 75,
    'timestamp': '2025-12-05T12:00:00',
    'findings': {
        'react_version': '19.0.0',
        'react_19_detected': True,
        'rsc_enabled': True
    },
    'endpoints': [
        {'url': 'https://example.com/_next/rsc', 'status': 200, 'flight_protocol': True}
    ],
    'server_actions': {'detected': True},
    'score_factors': ['+40: Vulnerable version', '+25: Flight protocol confirmed'],
    'waf_protection': {'protected': False},
    'indicators': {'nextjs': True},
    'rce_confirmed': False
}

# Mock results list for analysis testing
MOCK_RESULTS = [
    {
        'url': 'https://example.com',
        'vulnerable': True,
        'confidence': 'high',
        'waf_protection': {'protected': True, 'waf_type': 'Cloudflare'},
        'cloud_provider': {'provider': 'AWS'},
        'os_info': {'os': 'linux'},
        'rce_confirmed': False
    },
    {
        'url': 'https://test.com',
        'vulnerable': False,
        'confidence': 'none'
    }
]

# Mock report data
MOCK_REPORT_DATA = {
    'url': 'https://example.com',
    'timestamp': '2025-12-05T12:00:00',
    'confidence': 'high',
    'confidence_score': 75,
    'vulnerable': True,
    'waf_protection': {'protected': False},
    'findings': {
        'react_version': '19.0.0',
        'react_19_detected': True,
        'rsc_enabled': True
    },
    'indicators': {'nextjs': True},
    'endpoints': [
        {'url': 'https://example.com/_next/rsc', 'status': 200, 'flight_protocol': True}
    ]
}

