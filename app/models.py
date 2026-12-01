from __future__ import annotations
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
VerificationStatus = Literal["CONFIRMED", "DOWNGRADED", "SUPPRESSED"]


class RepoMetadata(BaseModel):
    full_name: str
    html_url: str = ""
    description: str = ""
    stars: int = 0
    default_branch: str = "main"
    language: str = ""
    pushed_at: str = ""
    source: Literal["github_live", "custom_yaml", "benchmark_sample"] = "github_live"


class ScannedFile(BaseModel):
    path: str
    kind: Literal["workflow", "mcp_config", "manifest"] = "workflow"
    lines: int = 0
    sha: str = ""
    html_url: str = ""
    content: str = ""


class AttackChainNode(BaseModel):
    id: str
    stage: Literal["entry", "trigger", "sink", "impact"]
    label: str
    detail: str
    severity: Severity = "HIGH"


class Finding(BaseModel):
    id: str
    rule_id: str
    cwe: str
    title: str
    severity: Severity
    original_severity: Severity
    cvss: float
    verification: VerificationStatus = "CONFIRMED"
    file_path: str
    line_start: int
    line_end: int
    code_snippet: str
    trigger_context: str = ""
    permissions_context: str = ""
    description: str
    exploit_scenario: str
    critic_notes: str = ""
    remediation: str
    attack_chain: List[AttackChainNode] = Field(default_factory=list)
    patch_diff: str = ""
    fixed_snippet: str = ""


class AgentStepLog(BaseModel):
    agent: str
    role: str
    status: Literal["running", "completed", "warning"]
    duration_ms: int
    summary: str
    metrics: Dict[str, Any] = Field(default_factory=dict)


class AuditSummary(BaseModel):
    security_score: int  # 0-100 (100 = cleanest)
    risk_grade: Literal["A", "B", "C", "D", "F"]
    total_files_scanned: int
    total_workflows: int
    total_findings_raw: int
    confirmed_findings: int
    suppressed_false_positives: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    patches_generated: int
    shas_resolved: int = 0
    estimated_vrp_exposure_usd: str
    llm_enhanced: bool = False


class AuditReport(BaseModel):
    audit_id: str
    created_at: str
    repo: RepoMetadata
    summary: AuditSummary
    agent_trace: List[AgentStepLog]
    files: List[ScannedFile]
    findings: List[Finding]
    combined_patch_diff: str = ""
    patched_files: Dict[str, str] = Field(default_factory=dict)
    resolved_action_shas: Dict[str, str] = Field(default_factory=dict)
    pr_title: str = ""
    pr_body: str = ""
    gh_cli_script: str = ""
    markdown_report: str = ""
    sarif_report: Dict[str, Any] = Field(default_factory=dict)


class ScanRequest(BaseModel):
    repo: str = Field(..., description="GitHub repo slug (owner/repo) or URL, or sample:*")
    github_token: Optional[str] = None
    llm_api_key: Optional[str] = None
    llm_provider: Literal["none", "gemini", "openai"] = "none"
    resolve_shas: bool = True


class CustomYamlRequest(BaseModel):
    filename: str = ".github/workflows/ci.yml"
    content: str
    repo_name: str = "local/custom-audit"
    llm_api_key: Optional[str] = None
    llm_provider: Literal["none", "gemini", "openai"] = "none"


class CreatePRRequest(BaseModel):
    audit_id: str
    github_token: str
    target_repo: Optional[str] = None
    base_branch: Optional[str] = None
    pr_title: Optional[str] = None


class BatchScanRequest(BaseModel):
    targets: List[str] = Field(..., description="List of GitHub repo slugs (max 8) or a single org:<orgname>")
    github_token: Optional[str] = None
    resolve_shas: bool = False
