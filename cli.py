"""Command-line interface for the Phish Link Checker.

Usage:
    python cli.py https://www.google.com
    python cli.py https://paypa1-secure-login.xyz/verify --display-text paypal.com
    python cli.py https://bit.ly/3abc --json
    python cli.py --interactive
"""

from __future__ import annotations

import argparse
import json
import sys

from checker import analyse_url


def _print_report(report) -> None:
    print(f"\n{report.url}")
    print(f"Verdict: {report.verdict}  (score {report.score}/100)")
    print("=" * 60)
    if not report.findings:
        print("No warning signs found.")
    for finding in report.findings:
        print(f"[{finding.points:>2} pts] {finding.check}")
        print(f"         {finding.detail}")
    print("\nWhat to do:")
    for tip in report.advice:
        print(f"  - {tip}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check a link for phishing warning signs.")
    parser.add_argument("urls", nargs="*", help="URL(s) to check")
    parser.add_argument("--display-text",
                        help="Text the link shows (e.g. in an email)")
    parser.add_argument("--json", action="store_true",
                        help="Print the report as JSON")
    parser.add_argument("--interactive", action="store_true",
                        help="Prompt for URLs one at a time")
    args = parser.parse_args(argv)

    urls = list(args.urls)
    if args.interactive or not urls:
        print("Enter URLs to check (blank line to stop).")
        while True:
            line = input("URL: ").strip()
            if not line:
                break
            urls.append(line)
        if not urls:
            print("Nothing to check.")
            return 0

    reports = [analyse_url(u, args.display_text) for u in urls]
    if args.json:
        print(json.dumps(
            [{
                "url": r.url, "score": r.score, "verdict": r.verdict,
                "findings": [{"check": f.check, "points": f.points,
                              "detail": f.detail} for f in r.findings],
                "advice": r.advice,
            } for r in reports],
            indent=2,
        ))
    else:
        for report in reports:
            _print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
