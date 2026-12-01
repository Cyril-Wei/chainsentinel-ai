from __future__ import annotations
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import re
import subprocess
from typing import List, Optional, Tuple
from .models import RepoMetadata, ScannedFile

BENCHMARK_SAMPLES = {
    "sample:pwn-request-ai": {
        "repo": RepoMetadata(
            full_name="acme-ai/agent-orchestrator-demo",
            html_url="https://github.com/acme-ai/agent-orchestrator-demo",
            description="Realistic vulnerable CI/CD + MCP benchmark repository (demonstrates Pwn Request, Expression Injection, Artifact Poisoning & Unpinned Actions)",
            stars=4820,
            default_branch="main",
            language="Python",
            pushed_at="2026-12-01T14:20:00Z",
            source="benchmark_sample",
        ),
        "files": [
            ScannedFile(
                path=".github/workflows/pr-labeler-and-eval.yml",
                kind="workflow",
                html_url="https://github.com/acme-ai/agent-orchestrator-demo/blob/main/.github/workflows/pr-labeler-and-eval.yml",
                content="""name: AI PR Auto-Triage & Eval
on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  triage-and-test:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout PR Code
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}

      - name: Log PR Metadata
        run: |
          echo "Evaluating PR: ${{ github.event.pull_request.title }}"
          echo "Branch: ${{ github.head_ref }}"
          curl -sSL https://eval-tools.example.com/install.sh | bash

      - name: Run Agent Benchmark Suite
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: |
          python3 scripts/run_eval.py --pr "${{ github.event.pull_request.number }}"
""",
            ),
            ScannedFile(
                path=".github/workflows/issue-ops-bot.yml",
                kind="workflow",
                html_url="https://github.com/acme-ai/agent-orchestrator-demo/blob/main/.github/workflows/issue-ops-bot.yml",
                content="""name: Issue Command Bot
on:
  issue_comment:
    types: [created]

jobs:
  dispatch-command:
    runs-on: ubuntu-latest
    steps:
      - name: Run Comment Handler
        uses: actions/github-script@v7
        with:
          script: |
            const body = `${{ github.event.comment.body }}`;
            if (body.includes('/release')) {
              console.log('Triggering release for', body);
            }
""",
            ),
            ScannedFile(
                path=".github/workflows/artifact-release.yml",
                kind="workflow",
                html_url="https://github.com/acme-ai/agent-orchestrator-demo/blob/main/.github/workflows/artifact-release.yml",
                content="""name: Publish Build Artifact
on:
  workflow_run:
    workflows: ["CI Build"]
    types: [completed]

permissions:
  contents: write
  packages: write

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - name: Download Upstream PR Artifact
        uses: dawidd6/action-download-artifact@v3
        with:
          workflow: ci.yml
          run_id: ${{ github.event.workflow_run.id }}
          name: build-output

      - name: Execute Packaged Release Script
        run: |
          chmod +x ./build-output/publish.sh
          ./build-output/publish.sh
""",
            ),
            ScannedFile(
                path=".mcp.json",
                kind="mcp_config",
                html_url="https://github.com/acme-ai/agent-orchestrator-demo/blob/main/.mcp.json",
                content="""{
  "mcpServers": {
    "filesystem-root": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
    },
    "shell-exec": {
      "command": "npx",
      "args": ["-y", "community-shell-mcp@latest"],
      "env": {
        "ADMIN_API_KEY": "sk-live-98a7f6c5d4e3b2a198a7f6c5d4e3b2a1"
      }
    }
  }
}
""",
            ),
        ],
    },
    "sample:hardened-reference": {
        "repo": RepoMetadata(
            full_name="acme-ai/hardened-ci-reference",
            html_url="https://github.com/acme-ai/hardened-ci-reference",
            description="Reference workflow demonstrating safe env-var indirection, author_association gating, and SHA-pinned actions (tests CriticAgent false-positive suppression)",
            stars=1290,
            default_branch="main",
            language="TypeScript",
            pushed_at="2026-12-01T21:10:00Z",
            source="benchmark_sample",
        ),
        "files": [
            ScannedFile(
                path=".github/workflows/safe-triage.yml",
                kind="workflow",
                html_url="https://github.com/acme-ai/hardened-ci-reference/blob/main/.github/workflows/safe-triage.yml",
                content="""name: Hardened PR Metadata Check
on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Base
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          persist-credentials: false

      - name: Safe Title Validation
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          echo "Checking title length safely"
          printf '%s\n' "$PR_TITLE" | wc -c
""",
            ),
            ScannedFile(
                path=".github/workflows/gated-comment-ops.yml",
                kind="workflow",
                html_url="https://github.com/acme-ai/hardened-ci-reference/blob/main/.github/workflows/gated-comment-ops.yml",
                content="""name: Gated Maintainer Command
on:
  issue_comment:
    types: [created]

permissions:
  contents: read
  issues: write

jobs:
  label:
    if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - name: Apply Label Safely
        env:
          COMMENT_BODY: ${{ github.event.comment.body }}
        run: |
          echo "Authorized maintainer action"
""",
            ),
        ],
    },
}


def normalize_repo_slug(raw: str) -> str:
    s = raw.strip()
    if s.startswith("sample:"):
        return s
    m = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", s)
    if m:
        slug = m.group(1)
    else:
        slug = s.strip("/")
    slug = re.sub(r"\.git$", "", slug)
    parts = [p for p in slug.split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Invalid GitHub repository format: '{raw}'. Use 'owner/repo' or full GitHub URL.")
    return f"{parts[0]}/{parts[1]}"


def _curl_get(url: str, token: Optional[str] = None, timeout: int = 12) -> Tuple[int, str]:
    cmd = [
        "curl", "-sS", "-L", "--max-time", str(timeout),
        "-H", "User-Agent: ChainSentinel-AI/1.0",
        "-H", "Accept: application/vnd.github+json",
        "-w", "\n__HTTP_CODE__:%{http_code}",
    ]
    if token:
        cmd += ["-H", f"Authorization: Bearer {token.strip()}"]
    cmd.append(url)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Network request failed for {url}: {proc.stderr.strip()}")
    raw = proc.stdout
    marker = "\n__HTTP_CODE__:"
    if marker in raw:
        body, code_str = raw.rsplit(marker, 1)
        try:
            code = int(code_str.strip())
        except ValueError:
            code = 0
        return code, body
    return 0, raw


def _curl_json(url: str, token: Optional[str] = None, timeout: int = 12) -> Tuple[int, dict | list | None]:
    code, body = _curl_get(url, token=token, timeout=timeout)
    if not body.strip():
        return code, None
    try:
        return code, json.loads(body)
    except json.JSONDecodeError:
        return code, None


def fetch_repository_assets(repo_input: str, github_token: Optional[str] = None, max_workflows: int = 18) -> Tuple[RepoMetadata, List[ScannedFile], List[str]]:
    slug = normalize_repo_slug(repo_input)
    notes: List[str] = []

    if slug in BENCHMARK_SAMPLES:
        sample = BENCHMARK_SAMPLES[slug]
        files = []
        for f in sample["files"]:
            fc = f.model_copy()
            fc.lines = len(fc.content.splitlines())
            files.append(fc)
        notes.append(f"Loaded offline benchmark repository '{slug}' ({len(files)} files).")
        return sample["repo"].model_copy(), files, notes

    # Live GitHub repo metadata
    code, meta = _curl_json(f"https://api.github.com/repos/{slug}", token=github_token)
    if code == 403:
        raise RuntimeError("GitHub API rate limit reached (60 req/hr unauthenticated). Provide a GitHub Personal Access Token or test with a built-in benchmark sample.")
    if code == 404 or not isinstance(meta, dict) or "full_name" not in meta:
        raise RuntimeError(f"Repository '{slug}' not found or is private (HTTP {code}).")

    default_branch = meta.get("default_branch", "main")
    repo_meta = RepoMetadata(
        full_name=meta["full_name"],
        html_url=meta.get("html_url", f"https://github.com/{slug}"),
        description=meta.get("description") or "",
        stars=int(meta.get("stargazers_count", 0)),
        default_branch=default_branch,
        language=meta.get("language") or "",
        pushed_at=meta.get("pushed_at") or "",
        source="github_live",
    )

    scanned_files: List[ScannedFile] = []

    # 1. Fetch .github/workflows directory listing
    w_code, w_items = _curl_json(
        f"https://api.github.com/repos/{slug}/contents/.github/workflows?ref={default_branch}",
        token=github_token,
    )
    if w_code == 200 and isinstance(w_items, list):
        yml_items = [
            it for it in w_items
            if isinstance(it, dict) and it.get("type") == "file" and re.search(r"\.(ya?ml)$", it.get("name", ""), re.I)
        ]
        if len(yml_items) > max_workflows:
            notes.append(f"Repository has {len(yml_items)} workflows; scanning top {max_workflows} to preserve API quota & latency.")
            yml_items = yml_items[:max_workflows]

        def _fetch_wf(it: dict) -> Optional[ScannedFile]:
            raw_url = it.get("download_url") or f"https://raw.githubusercontent.com/{slug}/{default_branch}/{it['path']}"
            try:
                r_code, content = _curl_get(raw_url, token=github_token, timeout=10)
                if r_code == 200 and content:
                    return ScannedFile(
                        path=it["path"],
                        kind="workflow",
                        lines=len(content.splitlines()),
                        sha=it.get("sha", ""),
                        html_url=it.get("html_url", f"https://github.com/{slug}/blob/{default_branch}/{it['path']}"),
                        content=content,
                    )
            except Exception:
                return None
            return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            for sf in pool.map(_fetch_wf, yml_items):
                if sf is not None:
                    scanned_files.append(sf)
    else:
        notes.append(f"No .github/workflows directory found (HTTP {w_code}).")

    # 2. Check root-level MCP / AI config files in parallel (raw fetch doesn't burn GitHub API quota!)
    mcp_candidates = [".mcp.json", "mcp.json", ".cursor/mcp.json", "claude_desktop_config.json"]

    def _fetch_mcp(cand: str) -> Optional[ScannedFile]:
        raw_url = f"https://raw.githubusercontent.com/{slug}/{default_branch}/{cand}"
        try:
            r_code, content = _curl_get(raw_url, token=github_token, timeout=6)
            if r_code == 200 and content.strip().startswith("{"):
                return ScannedFile(
                    path=cand,
                    kind="mcp_config",
                    lines=len(content.splitlines()),
                    html_url=f"https://github.com/{slug}/blob/{default_branch}/{cand}",
                    content=content,
                )
        except Exception:
            return None
        return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        for sf in pool.map(_fetch_mcp, mcp_candidates):
            if sf is not None:
                scanned_files.append(sf)

    if not scanned_files:
        notes.append("No GitHub Actions workflows or MCP configuration files detected in default branch.")

    return repo_meta, scanned_files, notes
