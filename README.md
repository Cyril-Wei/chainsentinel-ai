# ChainSentinel AI

**Multi-Agent GitHub Actions & MCP Supply-Chain Security Orchestrator**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-chainsentinel--ai-10b981?style=for-the-badge)](https://chainsentinel-ai-u0yj.onrender.com)
[![GitHub Repo](https://img.shields.io/badge/GitHub-Cyril--Wei%2Fchainsentinel--ai-22d3ee?style=for-the-badge)](https://github.com/Cyril-Wei/chainsentinel-ai)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-22d3ee.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-SSE%20Streaming-10b981.svg)](https://fastapi.tiangolo.com/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20Compatible-6366f1.svg)](https://sarifweb.azurewebsites.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b.svg)](#license)

> **Live Web Workbench**: **[https://chainsentinel-ai-u0yj.onrender.com](https://chainsentinel-ai-u0yj.onrender.com)**
>
> **Audit any public GitHub repository or AI Agent MCP manifest in ~3–5 seconds.** Four coordinated agents discover supply-chain attack surfaces, trace YAML AST & untrusted expression dataflows, eliminate false positives via adversarial mitigation verification, resolve live 40-char commit SHAs, and synthesize **`git apply`-ready Unified Diff patches + SARIF 2.1.0 reports**.

---

## Why ChainSentinel AI?

In 2025–2026, software supply-chain compromises shifted decisively toward **CI/CD pipelines (GitHub Actions)** and **AI Agent tool configs (`.mcp.json`)**:
- High-profile mutable tag hijacks (e.g., `tj-actions/changed-files`) compromised secrets across thousands of repositories.
- Leading bug bounty programs (such as Google OSS VRP) pivoted directly to prioritizing **build & release supply-chain integrity** (`$500 – $31,337+` per confirmed compromise).
- Traditional linters flood developers with noisy warnings without checking compensating controls (`author_association`, `permissions: read-all`, `env:` indirection) or producing actionable patches.

**ChainSentinel AI** solves this with a deterministic + LLM-extensible **4-Agent Orchestration Pipeline** that behaves like an autonomous DevSecOps team.

---

## Multi-Agent Architecture

```mermaid
flowchart LR
    U["GitHub Repo URL / Inline YAML & .mcp.json"] --> A1
    A1["01 · ReconAgent\nParallel GitHub API & Raw Asset Discovery"] --> A2
    A2["02 · TaintAuditAgent\nPyYAML AST + 12 CI/CD & MCP Security Rules"] --> A3
    A3["03 · CriticAgent\nAdversarial FP Filter, CVSS Calibration & Optional LLM Cross-Check"] --> A4
    A4["04 · PatchForgeAgent\nUnified Diff Auto-Patcher + SARIF 2.1.0 + VRP Markdown Report"]
    A4 --> UI["Real-Time SSE Workbench · CLI · Reusable GitHub Action"]
```

### The 4 Coordinated Agents
1. **`ReconAgent`** — Concurrently fetches repository metadata, `.github/workflows/*.yml`, and AI Agent MCP manifests (`.mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`) via an 8-worker thread pool (~3s average for 18-workflow production repositories).
2. **`TaintAuditAgent`** — Runs **12 high-signal supply-chain rules (`CS-001` – `CS-012`)** covering:
   - `CS-001` (CWE-829): `pull_request_target` + Untrusted PR Head Checkout (*Pwn Request*)
   - `CS-002` (CWE-78): Shell Command Injection via `${{ github.event.* }}` in `run:` blocks
   - `CS-003` (CWE-94): JavaScript Injection inside `actions/github-script`
   - `CS-004` (CWE-829): Privileged `workflow_run` Artifact Download + Execution (*Artifact Poisoning*)
   - `CS-005` / `CS-006`: Blanket `permissions: write-all` & Missing Least-Privilege Blocks
   - `CS-007`: Unpinned Third-Party Actions (mutable `@vN` / `@main` vs 40-char immutable commit SHA)
   - `CS-008`: CI Secret Exposure after Untrusted PR Checkout
   - `CS-009`: Unverified Remote Pipe-to-Shell (`curl | bash`)
   - `CS-010`: `actions/checkout` Persisting Privileged Token in `.git/config`
   - `CS-011`: AI/MCP Supply-Chain Risks (unpinned `npx -y`, root `/` filesystem exposure, hardcoded keys in `.mcp.json`)
   - `CS-012`: Ungated `issue_comment` / `discussion_comment` Triggers Missing `author_association` Checks
3. **`CriticAgent`** — Cross-checks every candidate finding against compensating controls (`env:` binding, explicit read-only permissions, `author_association` maintainer gates), suppresses false positives, calibrates CVSS scores, constructs end-to-end **SVG Attack Chain Graphs**, and optionally invokes **Gemini 2.0 Flash** or **GPT-4o-mini** for live semantic verification.
4. **`PatchForgeAgent`** — Live-resolves mutable third-party GitHub Action tags (`@v7`, `@main`) into **exact, immutable 40-char commit SHAs** via GitHub API, generates context-aware **`git apply`-ready Unified Diff patches**, opens **One-Click Automated Hardening PRs** (`/api/pr/create`), and compiles **SARIF 2.1.0** + VRP-grade Markdown reports.

### Highlights in v1.2.0 — Open Agentic Web (MVP Profile 0.3) Conformance
ChainSentinel AI publishes a fully conforming, CORS-enabled **Worldwide Open Agentic Web** site + browser runtime so other agents and websites can verify supply-chain trustworthiness before trusting a peer:
- **Site Manifest**: [`/agent-manifest.json`](https://chainsentinel-ai-u0yj.onrender.com/agent-manifest.json)
- **Portable Neuro SAN Network Definition**: [`/chainsentinel_trust_auditor.network.json`](https://chainsentinel-ai-u0yj.onrender.com/chainsentinel_trust_auditor.network.json)
- **Browser-Native JS Runtime**: [`/runtime/agentic-runtime.js`](https://chainsentinel-ai-u0yj.onrender.com/runtime/agentic-runtime.js) (validates peer manifests in-browser with explicit cross-origin user consent, `credentials: "omit"`, and zero key leakage)
- **Peer Link Map & A2A Agent Card**: [`/links.json`](https://chainsentinel-ai-u0yj.onrender.com/links.json) & [`/.well-known/agent-card.json`](https://chainsentinel-ai-u0yj.onrender.com/.well-known/agent-card.json)

### Highlights in v1.1.0
- **Live 40-Char Commit SHA Auto-Pinning**: Resolves mutable Action tags in real time (e.g., `astral-sh/setup-uv@v7` → `37802adc94f370d6bfd71619e3f0bf239e1f3b78`) directly inside Unified Diff patches.
- **One-Click Automated Hardening PR**: Creates a hardening branch, commits patched workflows via GitHub Contents API, and opens a ready-to-merge Pull Request (or generates a zero-token `git apply` + `gh pr create` CLI script).
- **Batch / Organization Sweeper**: Concurrently scans up to 6 repositories or an entire `org:<github-org>` via `/api/batch/scan`.
- **Live AI Ecosystem Security Leaderboard**: Built-in index tracking 10 flagship open-source AI repositories (**1.14M+ stars**, **147 live workflows**) with one-click live re-scan.

---

## Live Empirical Benchmark (10 Flagship Open-Source AI Repos · 1.14M+ Stars)

Measured live with ChainSentinel AI on December 2, 2026 (unauthenticated public GitHub scans):

| Repository | GitHub Stars | Workflows Scanned | Latency | Security Score | High/Med/Low Confirmed | Key Actionable Supply-Chain Findings |
|---|---:|---:|---:|---:|---:|---|
| `browser-use/browser-use` | 122,495 | 8 | 2.6s | **90 (A)** | 0H · 3M · 1L | Clean least-privilege posture; minor unpinned action hygiene |
| `crewAIInc/crewAI` | 61,407 | 18 | ~4.2s | **86 (B)** | 0H · 2M · 1L | Strong workflow isolation |
| `langchain-ai/langchain` | 150,242 | 18 | ~4.5s | **84 (B)** | 0H · 2M · 2L | Well-scoped CI triggers |
| `google/adk-python` | 22,468 | 14 | 4.1s | **78 (B)** | 1H · 4M · 0L | Public `discussion_answering.yml` trigger review (`CS-012`) |
| `ollama/ollama` | 188,739 | 7 | 3.3s | **76 (B)** | 0H · 17M · 4L | Mutable third-party Action tags across CI workflows |
| `run-llama/llama_index` | 53,094 | 16 | ~4.4s | **64 (C)** | 0H · 2M · 12L | Missing explicit workflow-level `permissions:` blocks |
| `comfyanonymous/ComfyUI` | 149,493 | 18 | 5.6s | **53 (D)** | 3H · 3M · 8L | Mutable `@main` branch action in PR CI & `@v2` in `stable-release.yml` |
| `modelcontextprotocol/servers` | 92,419 | 12 | 3.3s | **47 (D)** | 3H · 8M · 3L | Unpinned `astral-sh/setup-uv@v7` & `changesets/action@v2` in release pipelines |
| `All-Hands-AI/OpenHands` | 94,686 | 18 | 4.8s | **43 (D)** | 7H · 9M · 2L | Unpinned Docker & PR automation actions inside privileged release jobs |
| `n8n-io/n8n` | 212,744 | 18 | ~4.9s | **43 (D)** | 6H · 1M · 11L | Public `issue_comment` PR quality jobs (`CS-012` review) |

---

## Quick Start (< 30 Seconds)

### 1. Run the Real-Time Web Workbench
```bash
pip install -r requirements.txt
python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8765
```
Open **http://localhost:8765** — the workbench immediately streams a live 4-Agent SSE audit and lets you test any GitHub repository or paste your own YAML / `.mcp.json`.

### 2. Run via CLI (Local Dev & CI Pipelines)
```bash
# Audit any public GitHub repo and export SARIF + git-apply patch
python3 chainsentinel_cli.py modelcontextprotocol/servers \
  --sarif-out report.sarif.json \
  --patch-out hardening.patch \
  --fail-on-critical
```

### 3. Drop into GitHub Actions (`action.yml`)
```yaml
- name: Run ChainSentinel AI Supply-Chain Guard
  uses: ./
  with:
    fail-on-critical: "true"
    sarif-file: "chainsentinel.sarif.json"
```

### 4. One-Click Cloud Deployment
- **Render**: Push this repo to GitHub and click **New Blueprint** — `render.yaml` is pre-configured.
- **Docker / Fly.io / Cloud Run**:
  ```bash
  docker build -t chainsentinel-ai .
  docker run -p 8765:8765 chainsentinel-ai
  ```

### 5. Run Automated Tests
```bash
python3 -m unittest discover -s tests -v
```

---

## License
MIT License — free to use, self-host, and extend.
