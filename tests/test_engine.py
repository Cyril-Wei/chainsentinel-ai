"""Automated verification suite for ChainSentinel AI multi-agent engine."""
from __future__ import annotations
import asyncio
import unittest
from app.models import ScannedFile
from app.orchestrator import stream_audit_pipeline


def _run_sync(**kwargs):
    async def _collect():
        events = []
        async for e in stream_audit_pipeline(**kwargs):
            events.append(e)
        return events
    return asyncio.run(_collect())


class TestChainSentinelEngine(unittest.TestCase):
    def test_vulnerable_benchmark_detects_all_critical_chains(self):
        events = _run_sync(repo_input="sample:pwn-request-ai")
        complete = [e for e in events if e["event"] == "complete"]
        self.assertEqual(len(complete), 1)
        rep = complete[0]["report"]
        self.assertEqual(len(rep["agent_trace"]), 4)
        self.assertGreaterEqual(rep["summary"]["critical_count"], 4)
        rule_ids = {f["rule_id"] for f in rep["findings"]}
        for expected in ("CS-001", "CS-002", "CS-003", "CS-004", "CS-005", "CS-008", "CS-011", "CS-012"):
            self.assertIn(expected, rule_ids, f"Missing expected rule {expected}")
        self.assertIn("--- a/.github/workflows/", rep["combined_patch_diff"])
        self.assertEqual(rep["sarif_report"]["version"], "2.1.0")

    def test_hardened_reference_achieves_grade_a_zero_fp(self):
        events = _run_sync(repo_input="sample:hardened-reference")
        rep = [e for e in events if e["event"] == "complete"][0]["report"]
        self.assertEqual(rep["summary"]["security_score"], 100)
        self.assertEqual(rep["summary"]["risk_grade"], "A")
        self.assertEqual(rep["summary"]["confirmed_findings"], 0)

    def test_custom_yaml_inline_audit(self):
        sf = ScannedFile(
            path=".github/workflows/test.yml",
            kind="workflow",
            lines=12,
            content="""name: Test
on:
  pull_request_target:
permissions: write-all
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
""",
        )
        events = _run_sync(custom_file=sf, custom_repo_name="unit/test")
        rep = [e for e in events if e["event"] == "complete"][0]["report"]
        self.assertGreaterEqual(rep["summary"]["critical_count"], 2)
        self.assertTrue(rep["combined_patch_diff"].strip())
        self.assertIn("gh pr create", rep["gh_cli_script"])

    def test_sha_pinning_patch_rewrites_mutable_tag(self):
        from app.patch_generator import generate_patches
        from app.rules_engine import run_static_taint_engine

        sf = ScannedFile(
            path=".github/workflows/release.yml",
            kind="workflow",
            lines=12,
            content="""name: Release
on: [push]
permissions:
  contents: write
jobs:
  pub:
    runs-on: ubuntu-latest
    steps:
      - uses: astral-sh/setup-uv@v7
""",
        )
        findings = run_static_taint_engine([sf])
        fake_sha = "a" * 40
        _, diff, patched_files = generate_patches([sf], findings, resolved_shas={"astral-sh/setup-uv@v7": fake_sha})
        self.assertIn(f"astral-sh/setup-uv@{fake_sha} # v7", diff)
        self.assertIn(sf.path, patched_files)


if __name__ == "__main__":
    unittest.main()
