#!/usr/bin/env python3
"""
AI-powered subdomain prediction helper.

Called from scan.sh to predict additional subdomains based on patterns
in discovered subdomains from subfinder.

Usage:
    python -m src.discovery.predict_subdomains domain.com subs_file.txt [output_file.txt]
"""

import os
import sys
import argparse

# Add parent directory to path for imports
parent_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from src.scanner.ai_advisor import AIAdvisor


def main():
    parser = argparse.ArgumentParser(
        description='Predict additional subdomains using AI pattern recognition'
    )
    parser.add_argument('domain', help='Root domain (e.g., example.com)')
    parser.add_argument('subs_file', help='File containing known subdomains (one per line)')
    parser.add_argument('output', nargs='?', default='-',
                       help='Output file for predictions (default: stdout)')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output')
    parser.add_argument('--max-predictions', type=int, default=20,
                       help='Maximum predictions to generate (default: 20)')

    args = parser.parse_args()

    # Check API key
    if not os.environ.get('ANTHROPIC_API_KEY'):
        if args.verbose:
            print("[WARN] ANTHROPIC_API_KEY not set, skipping AI prediction", file=sys.stderr)
        sys.exit(0)

    # Read known subdomains
    try:
        with open(args.subs_file, 'r') as f:
            known_subs = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[ERROR] File not found: {args.subs_file}", file=sys.stderr)
        sys.exit(1)

    if not known_subs:
        if args.verbose:
            print("[INFO] No subdomains found in file, skipping prediction", file=sys.stderr)
        sys.exit(0)

    if args.verbose:
        print(f"[AI] Analyzing {len(known_subs)} known subdomains for {args.domain}...", file=sys.stderr)

    # Initialize AI advisor
    ai = AIAdvisor(verbose=args.verbose)

    if not ai.is_available:
        if args.verbose:
            print("[WARN] AI Advisor not available, skipping prediction", file=sys.stderr)
        sys.exit(0)

    # Get predictions
    predictions = ai.predict_subdomains(args.domain, known_subs)

    if not predictions:
        if args.verbose:
            print("[INFO] No new subdomains predicted", file=sys.stderr)
        sys.exit(0)

    # Limit predictions
    predictions = predictions[:args.max_predictions]

    if args.verbose:
        print(f"[AI] Predicted {len(predictions)} new subdomains", file=sys.stderr)
        stats = ai.get_stats()
        print(f"[AI] API calls: {stats['api_calls']}, Est. cost: {stats['estimated_cost']}", file=sys.stderr)

    # Output predictions (as full subdomains, not just prefixes)
    output_lines = [f"{pred}.{args.domain}" for pred in predictions]

    if args.output == '-':
        for line in output_lines:
            print(line)
    else:
        with open(args.output, 'w') as f:
            for line in output_lines:
                f.write(line + '\n')
        if args.verbose:
            print(f"[AI] Predictions saved to {args.output}", file=sys.stderr)


if __name__ == '__main__':
    main()
