#!/usr/bin/env python3
"""
CLI entry point for report generation
"""

import os
import sys
import argparse
import json

# Add parent directory to path
parent_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from src.reporting import ReportGenerator, ResultAnalyzer


def main():
    """Main CLI entry point for report generation"""
    parser = argparse.ArgumentParser(
        description='Analyze scan results and generate bug bounty reports'
    )
    parser.add_argument('-i', '--input', required=True, help='Input JSON file from scanner')
    parser.add_argument('-o', '--output-dir', default='reports', help='Output directory for reports')
    parser.add_argument('--confidence', choices=['high', 'medium', 'low', 'all'], 
                       default='high', help='Minimum confidence level to report')
    
    args = parser.parse_args()
    
    # Load results
    try:
        with open(args.input, 'r', encoding='utf-8') as f:
            results = json.load(f)
    except Exception as e:
        print(f"[!] Error loading results: {e}")
        return
    
    # Analyze results
    analyzer = ResultAnalyzer()
    analysis = analyzer.analyze(results)
    
    print(f"[*] Loaded {analysis['total_targets']} scan results")
    print(f"[*] Found {analysis['vulnerable_count']} vulnerable targets")
    
    # Filter results
    filtered = analyzer.filter_vulnerable(results)
    filtered = analyzer.filter_by_confidence(filtered, args.confidence)
    
    if not filtered:
        print("[!] No vulnerable targets found matching criteria")
        return
    
    # Create output directory
    os.makedirs(args.output_dir, exist_ok=True)
    
    # Generate reports
    print(f"[*] Generating reports for {len(filtered)} vulnerable targets...")
    print("[!] Reports include active exploitation threat context")
    
    generator = ReportGenerator()
    
    for i, result in enumerate(filtered, 1):
        report = generator.generate_report(result)
        
        # Clean filename
        domain = result['url'].replace('https://', '').replace('http://', '').replace('/', '_')
        confidence = result.get('confidence', 'unknown')
        filename = f"{args.output_dir}/report_{confidence}_{i}_{domain}.md"
        
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(report)
            print(f"[+] Generated: {filename}")
        except Exception as e:
            print(f"[!] Error generating report for {result['url']}: {e}")
    
    # Generate summary
    summary = generator.generate_summary(results)
    summary_file = f"{args.output_dir}/summary.md"
    try:
        with open(summary_file, 'w', encoding='utf-8') as f:
            f.write(summary)
        print(f"[+] Generated summary: {summary_file}")
    except Exception as e:
        print(f"[!] Error generating summary: {e}")
    
    print(f"\n[✓] Reports saved to {args.output_dir}/")
    print(f"[✓] Vulnerable: {analysis['vulnerable_count']}")
    print(f"[✓] High Confidence: {analysis['high_confidence']}")
    print(f"[✓] RCE Confirmed: {analysis['rce_confirmed']}")


if __name__ == '__main__':
    main()

