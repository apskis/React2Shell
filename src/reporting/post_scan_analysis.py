#!/usr/bin/env python3
"""
CLI entry point for AI-powered post-scan analysis
"""

import os
import sys
import argparse
import json

# Add parent directory to path
parent_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from src.reporting.ai_enhancer import AIReportEnhancer


def main():
    """Main CLI entry point for post-scan analysis"""
    parser = argparse.ArgumentParser(
        description='Generate AI-powered post-scan analysis with testing recommendations',
        epilog="""
Environment Variables:
  ANTHROPIC_API_KEY  - Anthropic API key for AI analysis (required)

Examples:
  # Generate analysis from scan results
  export ANTHROPIC_API_KEY="sk-ant-api03-..."
  python -m src.reporting.post_scan_analysis -i results.json -o analysis.md
        """
    )
    parser.add_argument('-i', '--input', required=True, help='Input JSON file from scanner')
    parser.add_argument('-o', '--output', required=True, help='Output markdown file for analysis')
    parser.add_argument('--summary-stats', help='JSON string with summary statistics')
    parser.add_argument('--api-key', help='Anthropic API key (or set ANTHROPIC_API_KEY env var)')
    
    args = parser.parse_args()
    
    # Load results
    try:
        with open(args.input, 'r', encoding='utf-8') as f:
            results = json.load(f)
    except Exception as e:
        print(f"[!] Error loading results: {e}", file=sys.stderr)
        return 1
    
    # Parse summary stats if provided
    summary_stats = None
    if args.summary_stats:
        try:
            summary_stats = json.loads(args.summary_stats)
        except json.JSONDecodeError:
            print(f"[!] Warning: Invalid summary stats JSON, continuing without it", file=sys.stderr)
    
    # Initialize AI enhancer
    enhancer = AIReportEnhancer(api_key=args.api_key)
    
    if not enhancer.is_available:
        print("[!] AI analysis unavailable. Set ANTHROPIC_API_KEY environment variable.", file=sys.stderr)
        return 1
    
    # Generate analysis
    try:
        print("[*] Generating AI-powered post-scan analysis...", file=sys.stderr)
        analysis = enhancer.generate_post_scan_analysis(results, summary_stats)
        
        if analysis:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(analysis)
            print(f"[+] Analysis saved to: {args.output}", file=sys.stderr)
            return 0
        else:
            print("[!] Analysis generation returned empty result", file=sys.stderr)
            return 1
            
    except Exception as e:
        print(f"[!] Error generating analysis: {e}", file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

