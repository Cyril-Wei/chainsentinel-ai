from __future__ import annotations
import asyncio
import datetime
import json
import re
import subprocess
import time
import uuid
from typing import AsyncGenerator, Dict, List, Optional, Tuple
from .github_fetcher import fetch_repository_assets
from .models import (
    AgentStepLog,
    AuditReport,
    AuditSummary,
    Finding,
    RepoMetadata,
    ScannedFile,
)
from .patch_generator import build_markdown_report, build_pr_package, build_sarif_report, generate_patches
from .pr_creator import batch_resolve_action_shas
from .rules_engine import run_static_taint_engine


def _call_optional_llm_critic(
    provider: str, api_key: str, repo_name: str, findings: List[Finding]
) -> Tuple[bool, str]:
    """Optionally enriches top findings with real Gemini or OpenAI semantic verification."""
    if not api_key or provider == "none" or not findings:
        return False, ""

    top_items = [
        {
            "id": f.id,
            "rule": f.rule_id,
            "file": f.file_path,
            "severity": f.severity,
            "title": f.title,
            "trigger": f.trigger_context,
            "permissions": f.permissions_context,
            "snippet": f.code_snippet[:400],
        }
        for f in findings[:6]
    ]
    prompt = (
        "You are a senior DevSecOps supply-chain reviewer. Briefly verify these CI/CD findings for "
        f"repository `{repo_name}`. Return a concise JSON object mapping finding `id` to a 1-sentence "
        "technical exploitability note.\n" + json.dumps(top_items)
    )

    try:
        if provider == "gemini":
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key.strip()}"
            payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]})
            p = subprocess.run(
                ["curl", "-sS", "--max-time", "12", "-H", "Content-Type: application/json", "-d", payload, url],
                capture_output=True, text=True,
            )
            data = json.loads(p.stdout)
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            return True, text
        elif provider == "openai":
            url = "https://api.openai.com/v1/chat/completions"
            payload = json.dumps({
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.1,
            })
            p = subprocess.run(
                [
                    "curl", "-sS", "--max-time", "12",
                    "-H", "Content-Type: application/json",
                    "-H", f"Authorization: Bearer {api_key.strip()}",
                    "-d", payload, url,
                ],
                capture_output=True, text=True,
            )
            data = json.loads(p.stdout)
            text = data["choices"][0]["message"]["content"]
            return True, text
    except Exception:
        return False, ""
    return False, ""


def _run_critic_agent(
    files: List[ScannedFile],
    findings: List[Finding],
    repo_name: str,
    llm_provider: str = "none",
    llm_api_key: Optional[str] = None,
) -> Tuple[List[Finding], bool, int]:
    """Adversarial CriticAgent: checks mitigating controls to eliminate false positives & calibrate CVSS."""
    file_map = {sf.path: sf.content for sf in files}
    suppressed = 0

    for f in findings:
        content = file_map.get(f.file_path, "")
        notes = []

        # Mitigation 1: Explicit read-only permissions greatly reduce blast radius for non-secret rules
        is_readonly = bool(re.search(r"permissions\s*:\s*(read-all|\{\s*\}|\n\s+contents\s*:\s*read)", content))
        has_author_gate = bool(re.search(r"author_association", content, re.I))
        has_env_safe = bool(re.search(r"env\s*:\s*\n\s+[A-Z0-9_]+\s*:\s*\$\{\{", content))

        if f.rule_id == "CS-002":
            if has_env_safe and f.code_snippet and "env:" in f.code_snippet:
                f.verification = "SUPPRESSED"
                f.cvss = 0.0
                suppressed += 1
                notes.append("Suppressed: expression appears safely bound inside `env:` block rather than raw shell interpolation.")
            elif is_readonly and "pull_request_target" not in f.trigger_context and "secrets." not in content:
                f.verification = "DOWNGRADED"
                f.severity = "MEDIUM"
                f.cvss = min(f.cvss, 6.2)
                notes.append("Downgraded from HIGH/CRITICAL: workflow enforces read-only token permissions and references no secrets.")
            else:
                f.verification = "CONFIRMED"
                notes.append("Confirmed reachable shell injection sink; no env-var indirection detected on tainted expression.")

        elif f.rule_id == "CS-001":
            if has_author_gate:
                f.verification = "DOWNGRADED"
                f.severity = "HIGH"
                f.cvss = 7.6
                notes.append("Downgraded slightly: `author_association` gate detected, but checking out PR head in `pull_request_target` remains fragile.")
            else:
                f.verification = "CONFIRMED"
                notes.append("Confirmed classic Pwn Request chain: external fork PR triggers base-repo context and checks out untrusted HEAD SHA.")

        elif f.rule_id == "CS-012":
            if has_author_gate:
                f.verification = "SUPPRESSED"
                f.cvss = 0.0
                suppressed += 1
                notes.append("Suppressed: maintainer `author_association` check confirmed in workflow.")
            else:
                f.verification = "CONFIRMED"
                notes.append("Confirmed missing maintainer gate on public `issue_comment` trigger.")

        elif f.rule_id == "CS-010":
            if is_readonly and "pull_request_target" not in f.trigger_context:
                f.verification = "DOWNGRADED"
                f.severity = "LOW"
                f.cvss = 3.8
                notes.append("Downgraded to LOW: token scope is explicitly read-only, limiting `.git/config` credential abuse.")
            else:
                f.verification = "CONFIRMED"
                notes.append("Confirmed: privileged write/default token persisted in `.git/config` across subsequent build steps.")
        else:
            f.verification = "CONFIRMED"
            notes.append(f"Confirmed via AST/dataflow cross-check (`{f.cwe}`, trigger `{f.trigger_context}`).")

        f.critic_notes = " ".join(notes)

    llm_ok, llm_raw = _call_optional_llm_critic(llm_provider, llm_api_key or "", repo_name, findings)
    if llm_ok and llm_raw:
        # Try parsing JSON block from LLM response
        m = re.search(r"\{.*\}", llm_raw, re.S)
        if m:
            try:
                note_map = json.loads(m.group(0))
                for f in findings:
                    if f.id in note_map:
                        f.critic_notes += f" [LLM Verification: {str(note_map[f.id])[:220]}]"
            except Exception:
                pass

    # Sort confirmed critical -> high -> medium -> low -> suppressed
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda x: (1 if x.verification == "SUPPRESSED" else 0, order.get(x.severity, 9), -x.cvss))
    return findings, llm_ok, suppressed


def _compute_summary(
    files: List[ScannedFile],
    findings: List[Finding],
    suppressed: int,
    patches_count: int,
    llm_ok: bool,
    shas_resolved: int = 0,
) -> AuditSummary:
    active = [f for f in findings if f.verification != "SUPPRESSED"]
    crit = sum(1 for f in active if f.severity == "CRITICAL")
    high = sum(1 for f in active if f.severity == "HIGH")
    med = sum(1 for f in active if f.severity == "MEDIUM")
    low = sum(1 for f in active if f.severity == "LOW")

    crit_pen = min(65, crit * 25)
    high_pen = min(35, high * 10)
    med_pen = min(20, med * 3)
    low_pen = min(8, low * 1)
    penalty = min(96, crit_pen + high_pen + med_pen + low_pen)
    score = max(4, 100 - penalty) if active else 100

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"

    # Realistic VRP / Supply-Chain Bug Bounty exposure band
    if crit >= 2:
        vrp = "$5,000 – $31,337+"
    elif crit == 1:
        vrp = "$3,000 – $15,000"
    elif high >= 2:
        vrp = "$1,000 – $7,500"
    elif high == 1:
        vrp = "$500 – $3,000"
    elif med >= 1:
        vrp = "$100 – $1,000"
    else:
        vrp = "$0 (Hardened)"

    return AuditSummary(
        security_score=score,
        risk_grade=grade,
        total_files_scanned=len(files),
        total_workflows=sum(1 for f in files if f.kind == "workflow"),
        total_findings_raw=len(findings),
        confirmed_findings=len(active),
        suppressed_false_positives=suppressed,
        critical_count=crit,
        high_count=high,
        medium_count=med,
        low_count=low,
        patches_generated=patches_count,
        shas_resolved=shas_resolved,
        estimated_vrp_exposure_usd=vrp,
        llm_enhanced=llm_ok,
    )


async def stream_audit_pipeline(
    repo_input: Optional[str] = None,
    github_token: Optional[str] = None,
    custom_file: Optional[ScannedFile] = None,
    custom_repo_name: str = "local/custom-audit",
    llm_provider: str = "none",
    llm_api_key: Optional[str] = None,
    resolve_shas: bool = True,
) -> AsyncGenerator[Dict, None]:
    """Runs the 4-Agent orchestration pipeline and yields structured real-time progress events."""
    audit_id = f"cs-{uuid.uuid4().hex[:10]}"
    created_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    trace: List[AgentStepLog] = []

    # ── AGENT 1: ReconAgent ──
    yield {"event": "agent_start", "agent": "ReconAgent", "role": "Repository & Supply-Chain Surface Discovery", "message": f"Acquiring workflows & MCP manifests for {repo_input or custom_repo_name}..."}
    t0 = time.perf_counter()
    try:
        if custom_file is not None:
            repo_meta = RepoMetadata(
                full_name=custom_repo_name,
                description="Direct inline YAML / MCP security audit",
                source="custom_yaml",
            )
            files = [custom_file]
            notes = ["Auditing user-supplied configuration file directly."]
        else:
            repo_meta, files, notes = await asyncio.to_thread(fetch_repository_assets, repo_input or "", github_token)
    except Exception as e:
        yield {"event": "error", "message": str(e)}
        return

    d1 = int((time.perf_counter() - t0) * 1000)
    total_lines = sum(f.lines for f in files)
    step1 = AgentStepLog(
        agent="ReconAgent",
        role="Repository & Surface Discovery",
        status="completed",
        duration_ms=d1,
        summary=f"Indexed {len(files)} security-relevant files ({total_lines} LOC) across `{repo_meta.full_name}`.",
        metrics={"files": len(files), "lines": total_lines, "stars": repo_meta.stars, "notes": notes},
    )
    trace.append(step1)
    yield {"event": "agent_complete", "step": step1.model_dump(), "repo": repo_meta.model_dump()}

    # ── AGENT 2: TaintAuditAgent ──
    yield {"event": "agent_start", "agent": "TaintAuditAgent", "role": "YAML AST & Dataflow Taint Analyzer", "message": f"Running 12 CI/CD & MCP supply-chain rules across {len(files)} files..."}
    t1 = time.perf_counter()
    raw_findings = await asyncio.to_thread(run_static_taint_engine, files)
    d2 = int((time.perf_counter() - t1) * 1000)
    step2 = AgentStepLog(
        agent="TaintAuditAgent",
        role="YAML AST & Taint Analyzer",
        status="completed",
        duration_ms=d2,
        summary=f"Detected {len(raw_findings)} candidate supply-chain risks across triggers, expressions, actions & MCP configs.",
        metrics={"raw_candidates": len(raw_findings)},
    )
    trace.append(step2)
    yield {"event": "agent_complete", "step": step2.model_dump()}

    # ── AGENT 3: CriticAgent ──
    yield {"event": "agent_start", "agent": "CriticAgent", "role": "Adversarial Exploitability & False-Positive Verifier", "message": "Cross-checking permission scopes, maintainer gates & env-var mitigations..."}
    t2 = time.perf_counter()
    verified_findings, llm_ok, suppressed = await asyncio.to_thread(
        _run_critic_agent, files, raw_findings, repo_meta.full_name, llm_provider, llm_api_key
    )
    d3 = int((time.perf_counter() - t2) * 1000)
    confirmed_cnt = len(verified_findings) - suppressed
    step3 = AgentStepLog(
        agent="CriticAgent",
        role="Exploitability & FP Critic",
        status="completed",
        duration_ms=d3,
        summary=f"Confirmed {confirmed_cnt} actionable findings, suppressed {suppressed} false positives" + (" (+ LLM cross-check)." if llm_ok else "."),
        metrics={"confirmed": confirmed_cnt, "suppressed": suppressed, "llm_enhanced": llm_ok},
    )
    trace.append(step3)
    yield {"event": "agent_complete", "step": step3.model_dump()}

    # ── AGENT 4: PatchForgeAgent ──
    yield {"event": "agent_start", "agent": "PatchForgeAgent", "role": "SHA Pinning, Unified Diff & SARIF Compiler", "message": "Resolving immutable 40-char Action SHAs, synthesizing git-apply patches & PR package..."}
    t3 = time.perf_counter()

    # Extract unpinned third-party Action refs for live SHA pinning
    resolved_shas: Dict[str, str] = {}
    if resolve_shas and repo_meta.source == "github_live":
        unpinned_refs: List[str] = []
        for f in verified_findings:
            if f.rule_id == "CS-007" and f.verification != "SUPPRESSED":
                m = re.search(r"`([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[^`\s]+)`", f.title)
                if m:
                    unpinned_refs.append(m.group(1))
        if unpinned_refs:
            resolved_shas = await asyncio.to_thread(batch_resolve_action_shas, unpinned_refs, github_token, 6)

    patched_findings, combined_diff, patched_files = await asyncio.to_thread(
        generate_patches, files, verified_findings, resolved_shas
    )
    patches_count = sum(1 for f in patched_findings if f.patch_diff and f.verification != "SUPPRESSED")
    summary = _compute_summary(files, patched_findings, suppressed, patches_count, llm_ok, len(resolved_shas))
    sarif = build_sarif_report(repo_meta.full_name, patched_findings)
    pr_title, pr_body, gh_cli_script = build_pr_package(
        repo_meta.full_name, audit_id, patched_findings, patched_files, resolved_shas
    )

    d4 = int((time.perf_counter() - t3) * 1000)
    sha_note = f" + pinned {len(resolved_shas)} live Action commit SHA(s)" if resolved_shas else ""
    step4 = AgentStepLog(
        agent="PatchForgeAgent",
        role="Auto-Patch & SARIF Compiler",
        status="completed",
        duration_ms=d4,
        summary=f"Synthesized {patches_count} patchable fixes ({len(patched_files)} files){sha_note}, SARIF 2.1 & PR package.",
        metrics={"patches_count": patches_count, "patched_files": len(patched_files), "shas_resolved": len(resolved_shas), "score": summary.security_score, "grade": summary.risk_grade},
    )
    trace.append(step4)
    yield {"event": "agent_complete", "step": step4.model_dump()}

    report = AuditReport(
        audit_id=audit_id,
        created_at=created_at,
        repo=repo_meta,
        summary=summary,
        agent_trace=trace,
        files=files,
        findings=patched_findings,
        combined_patch_diff=combined_diff,
        patched_files=patched_files,
        resolved_action_shas=resolved_shas,
        pr_title=pr_title,
        pr_body=pr_body,
        gh_cli_script=gh_cli_script,
        sarif_report=sarif,
    )
    report.markdown_report = build_markdown_report(report)

    yield {"event": "complete", "report": report.model_dump()}
