#!/usr/bin/env python3
"""ChainSentinel AI — Command-Line Supply-Chain Security Orchestrator."""
from __future__ import annotations
import argparse
import asyncio
import json
import sys
from pathlib import Path
from app.orchestrator import stream_audit_pipeline


async def run_cli(args: argparse.Namespace) -> int:
    final_report = None
    async for evt in stream_audit_pipeline(
        repo_input=args.repo,
        github_token=args.github_token,
        llm_provider=args.llm_provider,
        llm_api_key=args.llm_api_key,
    ):
        kind = evt.get("event")
        if kind == "error":
            print(f"[ERROR] {evt['message']}", file=sys.stderr)
            return 2
        elif kind == "agent_complete" and not args.quiet:
            st = evt["step"]
            print(f"  ✓ [{st['agent']}] ({st['duration_ms']}ms) {st['summary']}", file=sys.stderr)
        elif kind == "complete":
            final_report = evt["report"]

    if not final_report:
        print("[ERROR] Pipeline did not produce a report.", file=sys.stderr)
        return 2

    s = final_report["summary"]
    if not args.quiet:
        print(
            f"\nChainSentinel AI Result for {final_report['repo']['full_name']}:\n"
            f"  Score: {s['security_score']}/100 (Grade {s['risk_grade']}) | "
            f"Confirmed: {s['confirmed_findings']} (C:{s['critical_count']} H:{s['high_count']} M:{s['medium_count']} L:{s['low_count']}) | "
            f"FP Suppressed: {s['suppressed_false_positives']} | Est. VRP Exposure: {s['estimated_vrp_exposure_usd']}\n",
            file=sys.stderr,
        )

    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(final_report["sarif_report"], indent=2), encoding="utf-8")
        print(f"Wrote SARIF 2.1.0 report to {args.sarif_out}", file=sys.stderr)

    if args.patch_out:
        Path(args.patch_out).write_text(final_report["combined_patch_diff"] or "# Clean\n", encoding="utf-8")
        print(f"Wrote unified diff patch to {args.patch_out}", file=sys.stderr)

    if args.format == "json":
        print(json.dumps(final_report, indent=2, ensure_ascii=False))
    elif args.format == "markdown":
        print(final_report["markdown_report"])
    elif args.format == "sarif":
        print(json.dumps(final_report["sarif_report"], indent=2))

    if args.fail_on_critical and s["critical_count"] > 0:
        return 1
    if args.fail_on_high and (s["critical_count"] > 0 or s["high_count"] > 0):
        return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="ChainSentinel AI — Multi-Agent CI/CD & MCP Supply-Chain Auditor")
    parser.add_argument("repo", help="GitHub repo (owner/repo or URL) or sample:pwn-request-ai")
    parser.add_argument("--github-token", default=None, help="Optional GitHub PAT")
    parser.add_argument("--llm-provider", choices=["none", "gemini", "openai"], default="none")
    parser.add_argument("--llm-api-key", default=None)
    parser.add_argument("--format", choices=["summary", "markdown", "json", "sarif"], default="summary")
    parser.add_argument("--sarif-out", default=None, help="Write SARIF 2.1.0 output file")
    parser.add_argument("--patch-out", default=None, help="Write unified diff .patch file")
    parser.add_argument("--fail-on-critical", action="store_true", help="Exit 1 if any CRITICAL finding is confirmed")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 1 if any CRITICAL/HIGH finding is confirmed")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()
    sys.exit(asyncio.run(run_cli(args)))


if __name__ == "__main__":
    main()
