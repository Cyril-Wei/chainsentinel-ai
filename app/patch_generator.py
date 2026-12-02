from __future__ import annotations
import difflib
import re
from typing import Any, Dict, List, Tuple
from .models import AuditReport, Finding, ScannedFile


def _generate_file_hardened_content(
    sf: ScannedFile,
    file_findings: List[Finding],
    resolved_shas: Dict[str, str] | None = None,
) -> str:
    content = sf.content
    lines = content.splitlines(keepends=True)
    sha_map = resolved_shas or {}

    rule_ids = {f.rule_id for f in file_findings if f.verification != "SUPPRESSED"}

    if sf.kind == "workflow":
        new_lines = list(lines)

        # 1. Fix permissions: write-all -> least privilege
        if "CS-005" in rule_ids:
            for i, ln in enumerate(new_lines):
                if re.search(r"permissions\s*:\s*write-all", ln, re.I):
                    indent = ln[: len(ln) - len(ln.lstrip())]
                    new_lines[i] = f"{indent}permissions:\n{indent}  contents: read  # Hardened by ChainSentinel AI\n"

        # 2. Add missing top-level permissions before jobs:
        if "CS-006" in rule_ids and not any(re.match(r"^\s*permissions\s*:", l) for l in new_lines):
            for i, ln in enumerate(new_lines):
                if re.match(r"^jobs\s*:", ln):
                    new_lines.insert(i, "permissions:\n  contents: read  # Added least-privilege default by ChainSentinel AI\n\n")
                    break

        # 3. Fix CS-001: pull_request_target untrusted checkout ref
        if "CS-001" in rule_ids:
            for i, ln in enumerate(new_lines):
                if re.search(r"ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head", ln, re.I):
                    indent = ln[: len(ln) - len(ln.lstrip())]
                    new_lines[i] = f"{indent}# REMOVED UNSAFE PR HEAD CHECKOUT (CS-001) — checkout trusted base branch only\n{indent}persist-credentials: false\n"

        # 4. Fix CS-002: inline untrusted expression in run: -> safe env reference comment + placeholder
        if "CS-002" in rule_ids:
            expr_rx = re.compile(
                r"\$\{\{\s*(github\.(?:event\.(?:issue|pull_request|comment|review|discussion)\.[a-zA-Z0-9_.]+|head_ref))\s*\}\}"
            )
            patched = []
            for ln in new_lines:
                if expr_rx.search(ln) and not re.match(r"^\s*[A-Z0-9_]+\s*:", ln):
                    def _repl(m: re.Match) -> str:
                        var_name = "UNTRUSTED_" + m.group(1).split(".")[-1].upper()
                        return f"${var_name}"
                    orig_exprs = expr_rx.findall(ln)
                    indent = ln[: len(ln) - len(ln.lstrip())]
                    # Note env binding guidance inline right above if in shell
                    safe_ln = expr_rx.sub(_repl, ln)
                    env_hint = ", ".join(f"UNTRUSTED_{e.split('.')[-1].upper()}=${{{{ {e} }}}}" for e in orig_exprs)
                    patched.append(f"{indent}# ChainSentinel CS-002 Fix: bind via step env ({env_hint})\n")
                    patched.append(safe_ln)
                else:
                    patched.append(ln)
            new_lines = patched

        # 5. Fix CS-003: github-script `${{ github.event.comment.body }}` -> context.payload
        if "CS-003" in rule_ids:
            for i, ln in enumerate(new_lines):
                if "github.event.comment.body" in ln and "${{" in ln:
                    new_lines[i] = re.sub(
                        r"`?\$\{\{\s*github\.event\.comment\.body\s*\}\}`?",
                        "context.payload.comment.body",
                        ln,
                    )

        # 6. Fix CS-010: persist-credentials: false on actions/checkout
        if "CS-010" in rule_ids:
            patched = []
            i = 0
            while i < len(new_lines):
                ln = new_lines[i]
                patched.append(ln)
                if "actions/checkout@" in ln:
                    # Look ahead a few lines for persist-credentials
                    look = "".join(new_lines[i + 1 : min(len(new_lines), i + 5)])
                    if "persist-credentials" not in look:
                        indent = ln[: len(ln) - len(ln.lstrip())]
                        if not re.match(r"^\s+with\s*:", new_lines[i + 1] if i + 1 < len(new_lines) else ""):
                            patched.append(f"{indent}  with:\n{indent}    persist-credentials: false  # Hardened by ChainSentinel AI\n")
                i += 1
            new_lines = patched

        # 7. Fix CS-012: add maintainer author_association gate on issue_comment jobs
        if "CS-012" in rule_ids:
            patched = []
            for ln in new_lines:
                patched.append(ln)
                if re.match(r"^\s+runs-on\s*:", ln):
                    indent = ln[: len(ln) - len(ln.lstrip())]
                    patched.append(
                        f"{indent}if: contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)  # CS-012 Gate\n"
                    )
            new_lines = patched

        # 8. Fix CS-009: annotate curl | bash for checksum verification
        if "CS-009" in rule_ids:
            patched = []
            for ln in new_lines:
                if re.search(r"(curl|wget)\s+[^|\n]*\|\s*(sudo\s+)?(ba|z|da|a)?sh\b", ln, re.I):
                    indent = ln[: len(ln) - len(ln.lstrip())]
                    patched.append(f"{indent}# CS-009 Hardened: download, verify SHA-256 digest before executing instead of pipe-to-shell\n")
                    patched.append(f"{indent}# {ln.lstrip()}")
                else:
                    patched.append(ln)
            new_lines = patched

        # 9. Fix CS-007: pin unpinned third-party GitHub Actions to real resolved 40-char commit SHAs!
        if "CS-007" in rule_ids and sha_map:
            patched = []
            for ln in new_lines:
                replaced = ln
                for orig_uses, sha in sha_map.items():
                    if orig_uses in replaced and "@" in orig_uses:
                        act_name, orig_ref = orig_uses.rsplit("@", 1)
                        # Preserve line ending and append original ref as readable comment
                        eol = "\n" if replaced.endswith("\n") else ""
                        stripped = replaced.rstrip("\r\n")
                        # Avoid double pinning if already replaced
                        if sha not in stripped:
                            replaced = stripped.replace(orig_uses, f"{act_name}@{sha} # {orig_ref} (pinned by ChainSentinel AI)", 1) + eol
                patched.append(replaced)
            new_lines = patched

        return "".join(new_lines)

    elif sf.kind == "mcp_config":
        fixed = content
        # Pin root "/" -> "./workspace"
        fixed = re.sub(r'"/"', '"./workspace"', fixed)
        # Replace @latest with pinned placeholder
        fixed = re.sub(r'@latest"', '@1.0.0"', fixed)
        # Redact hardcoded secrets
        fixed = re.sub(r'"(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{25,})"', '"${ENV_SECRET_PLACEHOLDER}"', fixed)
        return fixed

    return content


def generate_patches(
    files: List[ScannedFile],
    findings: List[Finding],
    resolved_shas: Dict[str, str] | None = None,
) -> Tuple[List[Finding], str, Dict[str, str]]:
    by_file: Dict[str, List[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file_path, []).append(f)

    combined_diffs: List[str] = []
    file_diffs: Dict[str, str] = {}
    patched_files: Dict[str, str] = {}

    for sf in files:
        ff = [x for x in by_file.get(sf.path, []) if x.verification != "SUPPRESSED"]
        if not ff:
            continue
        hardened = _generate_file_hardened_content(sf, ff, resolved_shas=resolved_shas)
        if hardened != sf.content:
            diff_lines = list(
                difflib.unified_diff(
                    sf.content.splitlines(keepends=True),
                    hardened.splitlines(keepends=True),
                    fromfile=f"a/{sf.path}",
                    tofile=f"b/{sf.path}",
                    n=2,
                )
            )
            diff_str = "".join(diff_lines)
            file_diffs[sf.path] = diff_str
            patched_files[sf.path] = hardened
            combined_diffs.append(diff_str)

    for f in findings:
        if f.verification != "SUPPRESSED" and f.file_path in file_diffs:
            f.patch_diff = file_diffs[f.file_path]

    return findings, "\n".join(combined_diffs), patched_files


def build_pr_package(
    repo_name: str,
    audit_id: str,
    findings: List[Finding],
    patched_files: Dict[str, str],
    resolved_shas: Dict[str, str],
) -> Tuple[str, str, str]:
    active = [f for f in findings if f.verification != "SUPPRESSED"]
    patched_active = [f for f in active if f.file_path in patched_files]
    crit = sum(1 for f in patched_active if f.severity == "CRITICAL")
    high = sum(1 for f in patched_active if f.severity == "HIGH")

    pr_title = f"security(ci): harden {len(patched_files)} workflow/config file(s) ({crit} critical, {high} high)"
    body_lines = [
        "## ChainSentinel AI — Automated Supply-Chain Hardening PR",
        "",
        f"This pull request applies automated CI/CD & MCP supply-chain hardening patches generated by **ChainSentinel AI** (`audit_id: {audit_id}`).",
        "",
        "### Summary of Mitigations",
        f"- **Files hardened**: {len(patched_files)} (`{', '.join(list(patched_files.keys())[:6])}`)",
        f"- **Third-party Actions pinned to immutable 40-char commit SHAs**: {len(resolved_shas)}",
        "",
        "| Severity | Rule | CWE | File | Finding |",
        "|---|---|---|---|---|",
    ]
    for f in patched_active[:12]:
        body_lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.cwe}` | `{f.file_path}:{f.line_start}` | {f.title[:80]} |")

    if resolved_shas:
        body_lines += ["", "### Verified Immutable Action Commit SHAs"]
        for orig, sha in resolved_shas.items():
            body_lines.append(f"- `{orig}` → `{sha}`")

    body_lines += [
        "",
        "---",
        "*Generated by [ChainSentinel AI](https://github.com/Cyril-Wei/chainsentinel-ai) — Multi-Agent Supply-Chain Security Orchestrator.*",
    ]
    pr_body = "\n".join(body_lines)

    gh_cli_script = f"""# 1. Clone or navigate to your fork of {repo_name}
git checkout -b chainsentinel/hardening-{audit_id}

# 2. Apply the downloaded unified diff patch
curl -sSL "https://chainsentinel-ai-u0yj.onrender.com/api/report/{audit_id}/patch" -o chainsentinel.patch
git apply chainsentinel.patch

# 3. Review, commit & open Pull Request via GitHub CLI
git diff --stat
git add -A
git commit -m "{pr_title}"
gh pr create --title "{pr_title}" --body "Automated CI/CD supply-chain hardening generated by ChainSentinel AI ({audit_id})."
"""
    return pr_title, pr_body, gh_cli_script


def build_sarif_report(repo_name: str, findings: List[Finding]) -> Dict[str, Any]:
    sev_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }
    rules_seen: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        if f.verification == "SUPPRESSED":
            continue
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title[:80],
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {"tags": ["security", "supply-chain", f.cwe], "security-severity": str(f.cvss)},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": sev_map.get(f.severity, "warning"),
                "message": {"text": f"{f.title} — {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line_start), "endLine": max(1, f.line_end)},
                        }
                    }
                ],
                "properties": {
                    "cvss": f.cvss,
                    "cwe": f.cwe,
                    "verification": f.verification,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ChainSentinel AI",
                        "version": "1.1.0",
                        "informationUri": "https://github.com/Cyril-Wei/chainsentinel-ai",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
                "properties": {"repository": repo_name},
            }
        ],
    }


def build_markdown_report(report: AuditReport) -> str:
    s = report.summary
    lines = [
        f"# ChainSentinel AI — Supply-Chain Security Audit Report",
        "",
        f"- **Target Repository**: `{report.repo.full_name}` ({report.repo.html_url})",
        f"- **Audit ID**: `{report.audit_id}` | **Timestamp**: `{report.created_at}`",
        f"- **Security Score**: **{s.security_score}/100 (Grade {s.risk_grade})**",
        f"- **Files Audited**: {s.total_files_scanned} ({s.total_workflows} GitHub Workflows)",
        f"- **Confirmed Findings**: {s.confirmed_findings} (Critical: {s.critical_count}, High: {s.high_count}, Medium: {s.medium_count}, Low: {s.low_count}) | Suppressed False Positives: {s.suppressed_false_positives}",
        f"- **Estimated VRP / Bug Bounty Risk Exposure**: **{s.estimated_vrp_exposure_usd}**",
        "",
        "## Multi-Agent Execution Trace",
        "| Agent | Role | Status | Latency | Summary |",
        "|---|---|---|---|---|",
    ]
    for step in report.agent_trace:
        lines.append(f"| `{step.agent}` | {step.role} | {step.status} | {step.duration_ms}ms | {step.summary} |")

    lines.append("\n## Detailed Security Findings")
    confirmed = [f for f in report.findings if f.verification != "SUPPRESSED"]
    if not confirmed:
        lines.append("\nNo high-risk supply-chain vulnerabilities confirmed across scanned assets.")
    for idx, f in enumerate(confirmed, 1):
        lines += [
            f"\n### {idx}. [{f.severity}] {f.title} (`{f.rule_id}` / `{f.cwe}` · CVSS {f.cvss})",
            f"- **Location**: `{f.file_path}` (L{f.line_start}–L{f.line_end})",
            f"- **Trigger**: `{f.trigger_context}` | **Permissions**: `{f.permissions_context}` | **Critic Verdict**: `{f.verification}`",
            f"- **Analysis**: {f.description}",
            f"- **Exploit Scenario**: {f.exploit_scenario}",
            f"- **Critic Agent Review**: {f.critic_notes}",
            f"- **Remediation**: {f.remediation}",
            "",
            "```yaml",
            f.code_snippet,
            "```",
        ]

    if report.combined_patch_diff.strip():
        lines += [
            "\n## Auto-Generated Hardening Patch (`git apply` ready)",
            "```diff",
            report.combined_patch_diff.strip(),
            "```",
        ]

    return "\n".join(lines)
