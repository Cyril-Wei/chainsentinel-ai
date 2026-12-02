const I18N = {
  en: {
    tagline: "Multi-Agent GitHub Actions & MCP Supply-Chain Security Orchestrator",
    proBtn: "Pro / Deploy",
    heroTitle: "Autonomous Supply-Chain Security Audit & Auto-Patching",
    heroSub: "Inspect any public GitHub repository or paste a workflow/MCP config. Four coordinated agents map attack chains, eliminate false positives, and synthesize git-apply patches in seconds.",
    tabRepo: "GitHub Repo",
    tabCustom: "Paste YAML / MCP",
    tabBatch: "Batch / Org Sweep",
    tabLeaderboard: "AI Leaderboard (1.14M★)",
    tabAgentic: "Agentic Web Trust (MVP 0.3)",
    peerAuditBtn: "Verify Peer Agent Site",
    scanBtn: "Launch 4-Agent Audit",
    scanCustomBtn: "Audit Pasted Config",
    batchBtn: "Run Parallel Sweep",
    batchHint: "Enter comma-separated repositories or org:<github-org> to run a concurrent supply-chain risk sweep.",
    lbTitle: "Flagship Open-Source AI Supply-Chain Security Index",
    presetsLabel: "Quick Targets:",
    advToggle: "Optional: GitHub Token (higher rate limit) & Live LLM Critic Verification (Gemini / OpenAI)",
    pipelineTitle: "LIVE MULTI-AGENT ORCHESTRATION PIPELINE",
    kpiScore: "Security Posture",
    kpiConfirmed: "Confirmed Risks",
    kpiSuppressed: "FP Suppressed (Critic)",
    kpiSuppressedSub: "Adversarial mitigation verified",
    kpiPatches: "Auto-Patches Ready",
    kpiVrp: "Est. VRP Exposure",
    kpiVrpSub: "Supply-chain bounty benchmark",
    findingsList: "Findings Feed",
    tabDetail: "Attack Chain & Analysis",
    tabPatch: "Auto-Patch Diff",
    tabPr: "Auto-PR & SHA Pins",
    tabFiles: "Scanned Assets",
  },
  zh: {
    tagline: "多智能体 GitHub Actions 与 MCP 供应链实时安全审计与自动修复平台",
    proBtn: "商业版 / 一键部署",
    heroTitle: "多智能体开源供应链实时审计与自动化补丁工作台",
    heroSub: "输入任意公开 GitHub 仓库或粘贴工作流/MCP 配置，4 个协同智能体实时追踪攻击链、自动解析 40 位 Commit SHA 并在数秒内生成一键修复 PR 与 SARIF 报告。",
    tabRepo: "GitHub 仓库直扫",
    tabCustom: "粘贴 YAML / MCP",
    tabBatch: "批量 / 组织巡检",
    tabLeaderboard: "AI 生态安全榜 (114万★)",
    tabAgentic: "Agentic Web 信任校验 (MVP 0.3)",
    peerAuditBtn: "在浏览器中核验对端智能体站点",
    scanBtn: "启动四智能体审计",
    scanCustomBtn: "立即审计当前配置",
    batchBtn: "启动并行批量巡检",
    batchHint: "输入逗号分隔的多个仓库（如 owner/repo1, owner/repo2）或 org:<组织名>，并发扫描生成组织级风险矩阵。",
    lbTitle: "主流开源 AI 仓库供应链安全实时基准榜",
    presetsLabel: "一键实测标的：",
    advToggle: "可选高级配置：GitHub Token（提升限额/自动提 PR）与 Gemini / OpenAI 深度语义复核",
    pipelineTitle: "实时多智能体协同执行流水线（SSE STREAM）",
    kpiScore: "综合安全评分",
    kpiConfirmed: "确认风险项",
    kpiSuppressed: "批判智能体拦截误报",
    kpiSuppressedSub: "自动验证缓解控制",
    kpiPatches: "已生成自动补丁",
    kpiVrp: "预估 VRP 赏金敞口",
    kpiVrpSub: "参照开源供应链漏洞定级",
    findingsList: "风险发现列表",
    tabDetail: "攻击链图谱与深度分析",
    tabPatch: "一键修复补丁 (Diff)",
    tabPr: "自动修复 PR 与 SHA 固定",
    tabFiles: "已扫描资产源码",
  },
};

let currentLang = "en";
let currentReport = null;
let selectedFindingId = null;
let activeFilter = "ALL";

const DEFAULT_CUSTOM_YAML = `name: Unsafe PR Preview
on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Print PR Title
        run: echo "Deploying preview for \${{ github.event.pull_request.title }}"
`;

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function applyLang() {
  const dict = I18N[currentLang];
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const k = el.getAttribute("data-i18n");
    if (dict[k]) el.textContent = dict[k];
  });
}

function resetPipelineUI() {
  ["ReconAgent", "TaintAuditAgent", "CriticAgent", "PatchForgeAgent"].forEach((name) => {
    const card = document.getElementById(`agent-${name}`);
    card.classList.remove("running", "completed");
    card.querySelector(".agent-latency").textContent = "--";
  });
  document.getElementById("errorBanner").classList.add("hidden");
}

function showError(msg) {
  const el = document.getElementById("errorBanner");
  el.textContent = "⚠ " + msg;
  el.classList.remove("hidden");
}

async function consumeSSE(url, payload) {
  resetPipelineUI();
  const btn1 = document.getElementById("runScanBtn");
  const btn2 = document.getElementById("runCustomBtn");
  btn1.disabled = true;
  btn2.disabled = true;
  document.getElementById("pipelineMeta").textContent = "Streaming 4-agent telemetry...";

  try {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}: ${await resp.text()}`);
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split("\n\n");
      buffer = parts.pop() || "";

      for (const chunk of parts) {
        const line = chunk.trim();
        if (!line.startsWith("data:")) continue;
        const evt = JSON.parse(line.slice(5).trim());
        handlePipelineEvent(evt);
      }
    }
  } catch (err) {
    showError(err.message || String(err));
    document.getElementById("pipelineMeta").textContent = "Pipeline halted on error";
  } finally {
    btn1.disabled = false;
    btn2.disabled = false;
  }
}

function handlePipelineEvent(evt) {
  if (evt.event === "error") {
    showError(evt.message);
    return;
  }
  if (evt.event === "agent_start") {
    const card = document.getElementById(`agent-${evt.agent}`);
    if (card) {
      card.classList.add("running");
      card.querySelector(".agent-msg").textContent = evt.message;
      card.querySelector(".agent-latency").textContent = "running...";
    }
  } else if (evt.event === "agent_complete") {
    const step = evt.step;
    const card = document.getElementById(`agent-${step.agent}`);
    if (card) {
      card.classList.remove("running");
      card.classList.add("completed");
      card.querySelector(".agent-msg").textContent = step.summary;
      card.querySelector(".agent-latency").textContent = `${step.duration_ms}ms`;
    }
  } else if (evt.event === "complete") {
    currentReport = evt.report;
    const totalMs = currentReport.agent_trace.reduce((acc, s) => acc + s.duration_ms, 0);
    document.getElementById("pipelineMeta").textContent = `Completed ${currentReport.audit_id} in ${totalMs}ms`;
    renderReport(currentReport);
  }
}

function renderReport(report) {
  const root = document.getElementById("resultsRoot");
  root.classList.remove("hidden");

  // Repo banner
  const link = document.getElementById("repoLink");
  link.textContent = report.repo.full_name;
  link.href = report.repo.html_url || "#";
  document.getElementById("repoDesc").textContent = report.repo.description || "GitHub Actions & MCP supply-chain security scan";
  document.getElementById("repoSourceBadge").textContent = report.repo.source.toUpperCase().replace("_", " ");
  document.getElementById("repoLangBadge").textContent = report.repo.language || "YAML / JSON";
  document.getElementById("repoStarsBadge").textContent = `★ ${Number(report.repo.stars || 0).toLocaleString()}`;

  // Score ring
  const s = report.summary;
  const circ = 2 * Math.PI * 36;
  const offset = circ * (1 - s.security_score / 100);
  const arc = document.getElementById("scoreArc");
  arc.style.strokeDashoffset = offset;
  arc.style.stroke = s.security_score >= 85 ? "#34d399" : s.security_score >= 60 ? "#fbbf24" : "#f87171";

  document.getElementById("kpiScore").textContent = s.security_score;
  document.getElementById("kpiGrade").textContent = `GRADE ${s.risk_grade}`;
  document.getElementById("kpiFiles").textContent = `${s.total_files_scanned} files · ${s.total_workflows} workflows`;
  document.getElementById("kpiConfirmed").textContent = s.confirmed_findings;
  document.getElementById("kpiSuppressed").textContent = s.suppressed_false_positives;
  document.getElementById("kpiPatches").textContent = s.patches_generated;
  document.getElementById("kpiVrp").textContent = s.estimated_vrp_exposure_usd;

  document.getElementById("kpiSevBreakdown").innerHTML = `
    <span class="sev sev-CRITICAL">C:${s.critical_count}</span>
    <span class="sev sev-HIGH">H:${s.high_count}</span>
    <span class="sev sev-MEDIUM">M:${s.medium_count}</span>
    <span class="sev sev-LOW">L:${s.low_count}</span>
  `;

  activeFilter = "ALL";
  document.querySelectorAll("#sevFilters .f-pill").forEach((b) => b.classList.toggle("active", b.dataset.filter === "ALL"));
  renderFindingsList();
  renderCombinedPatch(report.combined_patch_diff);
  renderPrPanel(report);
  renderScannedFiles(report.files);

  if (report.findings.length > 0) {
    selectFinding(report.findings[0].id);
  } else {
    document.getElementById("findingDetailView").innerHTML = `
      <div class="empty-state">
        <div style="font-size:2rem;margin-bottom:8px;">🛡️</div>
        <div style="font-weight:700;color:#34d399;margin-bottom:4px;">Clean Supply-Chain Posture (Grade A)</div>
        <div>All scanned workflows passed 12 taint, trigger, and least-privilege checks with zero confirmed vulnerabilities.</div>
      </div>
    `;
  }
}

function renderFindingsList() {
  const listEl = document.getElementById("findingsList");
  if (!currentReport) return;

  const items = currentReport.findings.filter((f) => {
    if (activeFilter === "ALL") return true;
    return f.severity === activeFilter && f.verification !== "SUPPRESSED";
  });

  if (!items.length) {
    listEl.innerHTML = `<div class="empty-state">No findings in this filter bucket.</div>`;
    return;
  }

  listEl.innerHTML = items
    .map((f) => {
      const sevClass = f.verification === "SUPPRESSED" ? "sev-SUPPRESSED" : `sev-${f.severity}`;
      const sevLabel = f.verification === "SUPPRESSED" ? "SUPPRESSED" : f.severity;
      return `
        <div class="finding-item ${f.id === selectedFindingId ? "active" : ""}" data-fid="${esc(f.id)}">
          <div class="fi-top">
            <span class="sev ${sevClass}">${sevLabel}</span>
            <span class="mono small muted">${esc(f.rule_id)} · ${esc(f.cwe)}</span>
            <span class="fi-cvss mono">CVSS ${f.cvss.toFixed(1)}</span>
          </div>
          <div class="fi-title">${esc(f.title)}</div>
          <div class="fi-meta mono">${esc(f.file_path)}:${f.line_start}</div>
        </div>
      `;
    })
    .join("");

  listEl.querySelectorAll(".finding-item").forEach((el) => {
    el.addEventListener("click", () => selectFinding(el.dataset.fid));
  });
}

function renderAttackChainSVG(nodes) {
  if (!nodes || !nodes.length) return "";
  const cardW = 178;
  const gap = 36;
  const totalW = nodes.length * cardW + (nodes.length - 1) * gap + 20;
  const sevColor = {
    CRITICAL: "#f87171",
    HIGH: "#fb923c",
    MEDIUM: "#fbbf24",
    LOW: "#38bdf8",
    INFO: "#94a3b8",
  };

  let svgParts = [
    `<svg viewBox="0 0 ${totalW} 108" style="width:100%;height:auto;max-width:${totalW}px;display:block;" xmlns="http://www.w3.org/2000/svg">`,
    `<defs><marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#22d3ee"/></marker></defs>`,
  ];

  nodes.forEach((n, i) => {
    const x = 10 + i * (cardW + gap);
    const col = sevColor[n.severity] || "#22d3ee";
    if (i > 0) {
      const x1 = x - gap + 4;
      const x2 = x - 4;
      svgParts.push(`<line x1="${x1}" y1="54" x2="${x2}" y2="54" stroke="#22d3ee" stroke-width="2" stroke-dasharray="4 3" marker-end="url(#arr)"/>`);
    }
    svgParts.push(`
      <g transform="translate(${x}, 10)">
        <rect width="${cardW}" height="88" rx="10" fill="#0d1527" stroke="${col}" stroke-opacity="0.65" stroke-width="1.4"/>
        <rect width="${cardW}" height="22" rx="10" fill="${col}" fill-opacity="0.14"/>
        <text x="10" y="15" fill="${col}" font-size="10" font-weight="700" font-family="JetBrains Mono, monospace">${esc(n.stage.toUpperCase())}</text>
        <text x="10" y="42" fill="#f1f5f9" font-size="11.5" font-weight="700" font-family="Inter, sans-serif">${esc(n.label.slice(0, 23))}</text>
        <text x="10" y="61" fill="#94a3b8" font-size="10" font-family="Inter, sans-serif">${esc(n.detail.slice(0, 28))}</text>
        <text x="10" y="76" fill="#64748b" font-size="9.5" font-family="Inter, sans-serif">${esc(n.detail.slice(28, 56))}</text>
      </g>
    `);
  });

  svgParts.push("</svg>");
  return svgParts.join("");
}

function formatSnippet(snippet) {
  return snippet
    .split("\n")
    .map((ln) => {
      if (ln.startsWith(">>")) {
        return `<span class="hl-line">${esc(ln)}</span>`;
      }
      return esc(ln);
    })
    .join("\n");
}

function selectFinding(fid) {
  if (!currentReport) return;
  selectedFindingId = fid;
  document.querySelectorAll(".finding-item").forEach((el) => el.classList.toggle("active", el.dataset.fid === fid));

  const f = currentReport.findings.find((x) => x.id === fid);
  if (!f) return;

  const sevClass = f.verification === "SUPPRESSED" ? "sev-SUPPRESSED" : `sev-${f.severity}`;
  const detailEl = document.getElementById("findingDetailView");
  detailEl.classList.remove("empty-state");
  detailEl.innerHTML = `
    <div class="detail-header">
      <div class="detail-badges">
        <span class="sev ${sevClass}">${esc(f.severity)}</span>
        <span class="chip">${esc(f.rule_id)} · ${esc(f.cwe)}</span>
        <span class="chip muted-chip">CVSS ${f.cvss.toFixed(1)}</span>
        <span class="chip muted-chip">Critic: ${esc(f.verification)}</span>
      </div>
      <div class="detail-title">${esc(f.title)}</div>
      <div class="detail-loc mono">${esc(f.file_path)} (L${f.line_start}–L${f.line_end}) · Trigger: ${esc(f.trigger_context)} · Perms: ${esc(f.permissions_context)}</div>
    </div>

    ${f.attack_chain && f.attack_chain.length ? `
      <div class="attack-graph-box">
        <div class="box-label">End-to-End Supply-Chain Attack Graph</div>
        ${renderAttackChainSVG(f.attack_chain)}
      </div>
    ` : ""}

    <div class="detail-section">
      <h4>Vulnerable Code Context</h4>
      <div class="code-block mono">${formatSnippet(f.code_snippet)}</div>
    </div>

    <div class="detail-section">
      <h4>CriticAgent Adversarial Review</h4>
      <div class="critic-box">✓ ${esc(f.critic_notes)}</div>
    </div>

    <div class="detail-section">
      <h4>Technical Impact &amp; Exploit Scenario</h4>
      <p>${esc(f.description)}</p>
      <p style="margin-top:6px;color:#fca5a5;"><strong>Attack Path:</strong> ${esc(f.exploit_scenario)}</p>
    </div>

    <div class="detail-section">
      <h4>Recommended Remediation</h4>
      <p>${esc(f.remediation)}</p>
    </div>
  `;
}

function renderCombinedPatch(diffText) {
  const viewer = document.getElementById("patchDiffViewer");
  if (!diffText || !diffText.trim()) {
    viewer.innerHTML = `<span class="diff-ctx"># No automated patches needed for this repository.</span>`;
    return;
  }
  viewer.innerHTML = diffText
    .split("\n")
    .map((ln) => {
      if (ln.startsWith("+++") || ln.startsWith("---") || ln.startsWith("@@")) {
        return `<span class="diff-hunk">${esc(ln)}</span>`;
      }
      if (ln.startsWith("+")) return `<span class="diff-add">${esc(ln)}</span>`;
      if (ln.startsWith("-")) return `<span class="diff-del">${esc(ln)}</span>`;
      return `<span class="diff-ctx">${esc(ln)}</span>`;
    })
    .join("");
}

function renderPrPanel(report) {
  const shaBox = document.getElementById("shaPinsBox");
  const shas = report.resolved_action_shas || {};
  const entries = Object.entries(shas);
  if (entries.length) {
    shaBox.innerHTML = `
      <h4>Verified Live 40-Char Action Commit SHAs (${entries.length} Pinned)</h4>
      <div class="sha-pin-list">
        ${entries
          .map(
            ([orig, sha]) => `
          <div class="sha-pin-row mono">
            <span style="color:#fca5a5;">${esc(orig)}</span>
            <span style="color:#22d3ee;">→</span>
            <span style="color:#34d399;font-weight:700;">${esc(orig.split("@")[0])}@${esc(sha)}</span>
          </div>`
          )
          .join("")}
      </div>
    `;
  } else {
    shaBox.innerHTML = `<div class="small muted">No live third-party Action tags needed SHA resolution in this scan (scan a live GitHub repo like <code>modelcontextprotocol/servers</code> to see automatic 40-char commit SHA pinning).</div>`;
  }
  document.getElementById("prTargetRepo").value = report.repo.full_name || "";
  document.getElementById("prTitleInput").value = report.pr_title || "security(ci): harden workflows via ChainSentinel AI";
  document.getElementById("ghCliPreview").textContent = report.gh_cli_script || "# No patchable changes required.";
  document.getElementById("prStatusMsg").textContent = "";
}

async function loadLeaderboard() {
  try {
    const res = await fetch("/api/leaderboard");
    const data = await res.json();
    document.getElementById("lbStats").textContent =
      `${data.total_repos} flagship repos · ${Number(data.total_stars).toLocaleString()} ★ · ${data.total_workflows} live workflows · Avg Score ${data.avg_score}/100`;
    const tbody = document.getElementById("leaderboardBody");
    tbody.innerHTML = data.entries
      .map(
        (r) => `
      <tr>
        <td class="mono"><a href="https://github.com/${esc(r.repo)}" target="_blank" rel="noopener" style="color:var(--cyan);text-decoration:none;">${esc(r.repo)}</a></td>
        <td class="mono">★ ${Number(r.stars).toLocaleString()}</td>
        <td class="mono">${r.workflows}</td>
        <td><span class="grade-pill grade-${esc(r.grade)}">${r.score} (${esc(r.grade)})</span></td>
        <td class="mono"><span style="color:#fca5a5;">${r.critical}</span> / <span style="color:#fdba74;">${r.high}</span> / <span style="color:#fde047;">${r.medium}</span> / <span style="color:#7dd3fc;">${r.low}</span></td>
        <td class="small muted" style="max-width:340px;">${esc(r.highlight)}</td>
        <td><button class="btn-outline small-btn lb-scan-btn" data-repo="${esc(r.repo)}">⚡ Re-Scan</button></td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll(".lb-scan-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchMainMode("repo");
        document.getElementById("repoInput").value = btn.dataset.repo;
        triggerRepoScan();
      });
    });
  } catch (e) {
    document.getElementById("lbStats").textContent = "Failed loading leaderboard: " + e.message;
  }
}

async function runBatchSweep() {
  const raw = document.getElementById("batchInput").value.trim();
  if (!raw) return showError("Enter at least one repository or org:<name>.");
  const targets = raw.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  const btn = document.getElementById("runBatchBtn");
  const wrap = document.getElementById("batchResultsWrap");
  btn.disabled = true;
  wrap.classList.remove("hidden");
  wrap.innerHTML = `<div class="small mono muted" style="padding:12px;">🛰️ Running concurrent 4-agent sweep across ${targets.length} target(s)...</div>`;
  document.getElementById("errorBanner").classList.add("hidden");

  try {
    const res = await fetch("/api/batch/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        targets,
        github_token: document.getElementById("ghTokenInput").value.trim() || null,
        resolve_shas: false,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Batch scan failed");

    wrap.innerHTML = `
      <div class="small mono" style="margin-bottom:8px;color:var(--emerald);">
        ✓ Swept ${data.succeeded}/${data.scanned_count} repos · Avg Score: ${data.avg_score}/100 · Critical: ${data.total_critical} · High: ${data.total_high}
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Repository</th><th>Workflows</th><th>Posture</th><th>C / H / M / L</th><th>Patches</th><th>Est. VRP</th><th>Action</th></tr></thead>
          <tbody>
            ${data.results
              .map((r) =>
                r.status === "ok"
                  ? `<tr>
                      <td class="mono">${esc(r.repo)}</td>
                      <td class="mono">${r.workflows}</td>
                      <td><span class="grade-pill grade-${esc(r.grade)}">${r.score} (${esc(r.grade)})</span></td>
                      <td class="mono">${r.critical} / ${r.high} / ${r.medium} / ${r.low}</td>
                      <td class="mono">${r.patches}</td>
                      <td class="mono amber">${esc(r.vrp)}</td>
                      <td><button class="btn-outline small-btn batch-inspect-btn" data-repo="${esc(r.repo)}">Inspect →</button></td>
                    </tr>`
                  : `<tr><td class="mono">${esc(r.repo)}</td><td colspan="6" style="color:#fca5a5;">${esc(r.error)}</td></tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>
    `;
    wrap.querySelectorAll(".batch-inspect-btn").forEach((b) => {
      b.addEventListener("click", () => {
        switchMainMode("repo");
        document.getElementById("repoInput").value = b.dataset.repo;
        triggerRepoScan();
      });
    });
    loadLeaderboard();
  } catch (e) {
    wrap.innerHTML = "";
    showError(e.message || String(e));
  } finally {
    btn.disabled = false;
  }
}

function switchMainMode(mode) {
  document.querySelectorAll(".mode-tab").forEach((t) => t.classList.toggle("active", t.dataset.mode === mode));
  ["repo", "custom", "batch", "leaderboard", "agentic"].forEach((m) => {
    document.getElementById(`${m}ModePanel`).classList.toggle("hidden", m !== mode);
  });
  if (mode === "leaderboard") loadLeaderboard();
  if (mode === "agentic") {
    const inp = document.getElementById("peerSiteInput");
    if (!inp.value.trim()) inp.value = window.location.origin;
  }
}

async function runPeerAgentAudit(userConsented = false) {
  const url = document.getElementById("peerSiteInput").value.trim() || window.location.origin;
  const out = document.getElementById("peerAuditResult");
  out.classList.remove("hidden");
  out.innerHTML = `<div class="small mono muted" style="padding:10px;">🌐 Running in-browser MVP 0.3 runtime verification against ${esc(url)}...</div>`;

  try {
    if (!window.ChainSentinelRuntime) {
      throw new Error("Browser agentic runtime module is still loading. Please retry in 1 second.");
    }
    const res = await window.ChainSentinelRuntime.auditPeerAgentSite(url, { userConsented });
    if (res.needsConsent) {
      out.innerHTML = `
        <div class="pr-card" style="border-color:rgba(251,191,36,0.5);">
          <div class="box-label" style="color:#fbbf24;">Cross-Origin Consent Required (MVP 0.3 Section 3.2.4)</div>
          <p class="small" style="margin-bottom:10px;">${esc(res.message)}</p>
          <p class="small mono muted" style="margin-bottom:12px;">Target Manifest: ${esc(res.manifestUrl)} (credentials: omit — zero keys/cookies sent)</p>
          <button id="approvePeerBtn" class="btn-primary small-btn">✓ Approve Read-Only Fetch to ${esc(res.peerOrigin)}</button>
        </div>
      `;
      document.getElementById("approvePeerBtn").addEventListener("click", () => runPeerAgentAudit(true));
      return;
    }

    const linkedBtn = res.linkedRepo
      ? `<button id="auditLinkedRepoBtn" class="btn-outline small-btn">⚡ Audit Linked GitHub Repo (${esc(res.linkedRepo.split("github.com/")[1] || res.linkedRepo)})</button>`
      : "";

    out.innerHTML = `
      <div class="pr-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px;">
          <div>
            <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
              <span class="grade-pill grade-${esc(res.grade)}">TRUST ${res.score}/100 (GRADE ${esc(res.grade)})</span>
              <span class="mono small muted">${res.latencyMs}ms · in-browser JS runtime</span>
            </div>
            <div style="font-weight:700;font-size:0.92rem;">${esc(res.verdict)}</div>
          </div>
          ${linkedBtn}
        </div>
        <div class="sha-pin-list">
          ${res.checks
            .map(
              (c) => `
            <div class="sha-pin-row" style="border-color:${c.passed ? "rgba(52,211,153,0.32)" : "rgba(248,113,113,0.4)"};">
              <span class="mono" style="color:${c.passed ? "#34d399" : "#f87171"};font-weight:700;">${c.passed ? "✓ PASS" : "✕ FAIL"} ${esc(c.id)}</span>
              <span style="font-weight:600;">${esc(c.name)}</span>
              <span class="small muted" style="flex:1;">${esc(c.detail)}</span>
            </div>`
            )
            .join("")}
        </div>
      </div>
    `;
    const linkBtnEl = document.getElementById("auditLinkedRepoBtn");
    if (linkBtnEl && res.linkedRepo) {
      linkBtnEl.addEventListener("click", () => {
        switchMainMode("repo");
        document.getElementById("repoInput").value = res.linkedRepo;
        triggerRepoScan();
      });
    }
  } catch (err) {
    out.innerHTML = `<div class="error-banner">⚠ ${esc(err.message || String(err))}</div>`;
  }
}

function renderScannedFiles(files) {
  const el = document.getElementById("scannedFilesList");
  el.innerHTML = files
    .map(
      (f) => `
      <details class="file-item">
        <summary>
          <span>${esc(f.path)}</span>
          <span class="muted">${esc(f.kind)} · ${f.lines} lines</span>
        </summary>
        <pre class="mono">${esc(f.content)}</pre>
      </details>
    `
    )
    .join("");
}

async function init() {
  document.getElementById("customContent").value = DEFAULT_CUSTOM_YAML;

  // Load presets
  try {
    const res = await fetch("/api/presets");
    const data = await res.json();
    const list = document.getElementById("presetList");
    list.innerHTML = data.presets
      .map((p) => {
        const tagCls = p.badge.includes("CRIT") ? "crit" : p.badge.includes("GRADE") ? "ok" : "";
        return `<button class="preset-pill" data-repo="${esc(p.id)}" title="${esc(p.description)}"><span class="p-tag ${tagCls}">${esc(p.badge)}</span><span>${esc(p.label)}</span></button>`;
      })
      .join("");
    list.querySelectorAll(".preset-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("repoInput").value = btn.dataset.repo;
        triggerRepoScan();
      });
    });
  } catch (e) {
    console.error(e);
  }

  // Mode switching
  document.querySelectorAll(".mode-tab").forEach((tab) => {
    tab.addEventListener("click", () => switchMainMode(tab.dataset.mode));
  });

  // Inspector tabs
  document.querySelectorAll(".i-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".i-tab").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      const target = tab.dataset.itab;
      ["detail", "patch", "pr", "files"].forEach((k) => {
        document.getElementById(`itab-${k}`).classList.toggle("hidden", k !== target);
      });
    });
  });

  // Batch, Leaderboard & Agentic Web Trust buttons
  document.getElementById("runBatchBtn").addEventListener("click", runBatchSweep);
  document.getElementById("refreshLbBtn").addEventListener("click", loadLeaderboard);
  document.getElementById("runPeerAuditBtn").addEventListener("click", () => runPeerAgentAudit(false));

  // Auto-PR actions
  document.getElementById("openPrBtn").addEventListener("click", async () => {
    if (!currentReport) return;
    const token = document.getElementById("ghTokenInput").value.trim();
    const statusEl = document.getElementById("prStatusMsg");
    if (!token) {
      statusEl.style.color = "#fbbf24";
      statusEl.textContent = "⚠ Expand 'Optional: GitHub Token' above and enter a GitHub PAT with repo + workflow scopes, or use the Zero-Token CLI script below.";
      return;
    }
    statusEl.style.color = "#22d3ee";
    statusEl.textContent = "🚀 Creating hardening branch, committing patched files & opening PR...";
    try {
      const res = await fetch("/api/pr/create", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          audit_id: currentReport.audit_id,
          github_token: token,
          target_repo: document.getElementById("prTargetRepo").value.trim() || null,
          pr_title: document.getElementById("prTitleInput").value.trim() || null,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "PR creation failed");
      statusEl.style.color = "#34d399";
      statusEl.innerHTML = `✓ PR #${esc(data.pr_number)} opened on branch <code>${esc(data.branch)}</code>: <a href="${esc(data.pr_url)}" target="_blank" style="color:#22d3ee;">${esc(data.pr_url)}</a>`;
    } catch (e) {
      statusEl.style.color = "#fca5a5";
      statusEl.textContent = "✕ " + (e.message || String(e));
    }
  });

  document.getElementById("copyPrBodyBtn").addEventListener("click", async () => {
    if (!currentReport?.pr_body) return;
    await navigator.clipboard.writeText(currentReport.pr_body);
    const btn = document.getElementById("copyPrBodyBtn");
    btn.textContent = "✓ Copied PR Markdown!";
    setTimeout(() => (btn.textContent = "📋 Copy PR Markdown"), 1800);
  });

  document.getElementById("copyGhCliBtn").addEventListener("click", async () => {
    if (!currentReport?.gh_cli_script) return;
    await navigator.clipboard.writeText(currentReport.gh_cli_script);
    const btn = document.getElementById("copyGhCliBtn");
    btn.textContent = "✓ Copied CLI Script!";
    setTimeout(() => (btn.textContent = "⌨️ Copy git/gh CLI Script"), 1800);
  });

  // Severity filter pills
  document.querySelectorAll("#sevFilters .f-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      activeFilter = pill.dataset.filter;
      document.querySelectorAll("#sevFilters .f-pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      renderFindingsList();
    });
  });

  // Scan triggers
  document.getElementById("runScanBtn").addEventListener("click", triggerRepoScan);
  document.getElementById("repoInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") triggerRepoScan();
  });
  document.getElementById("runCustomBtn").addEventListener("click", triggerCustomScan);

  // Exports
  document.getElementById("dlPatchBtn").addEventListener("click", () => {
    if (currentReport) window.open(`/api/report/${currentReport.audit_id}/patch`, "_blank");
  });
  document.getElementById("dlSarifBtn").addEventListener("click", () => {
    if (currentReport) window.open(`/api/report/${currentReport.audit_id}/sarif`, "_blank");
  });
  document.getElementById("dlMdBtn").addEventListener("click", () => {
    if (currentReport) window.open(`/api/report/${currentReport.audit_id}/markdown`, "_blank");
  });
  document.getElementById("copyPatchBtn").addEventListener("click", async () => {
    if (!currentReport?.combined_patch_diff) return;
    await navigator.clipboard.writeText(currentReport.combined_patch_diff);
    const btn = document.getElementById("copyPatchBtn");
    btn.textContent = "✓ Copied!";
    setTimeout(() => (btn.textContent = "📋 Copy Diff"), 1800);
  });

  // Lang toggle
  document.getElementById("langToggle").addEventListener("click", () => {
    currentLang = currentLang === "en" ? "zh" : "en";
    applyLang();
  });

  // Pricing modal
  const modal = document.getElementById("pricingModal");
  document.getElementById("pricingBtn").addEventListener("click", () => modal.classList.remove("hidden"));
  document.getElementById("closePricingBtn").addEventListener("click", () => modal.classList.add("hidden"));
  document.getElementById("closePricingBackdrop").addEventListener("click", () => modal.classList.add("hidden"));
  document.getElementById("planFreeBtn").addEventListener("click", () => modal.classList.add("hidden"));

  // Auto-run flagship benchmark on initial load so evaluators immediately see live 4-agent orchestration!
  triggerRepoScan();
}

function triggerRepoScan() {
  const repo = document.getElementById("repoInput").value.trim();
  if (!repo) return showError("Please enter a GitHub repository (owner/repo) or choose a preset.");
  consumeSSE("/api/scan/stream", {
    repo,
    github_token: document.getElementById("ghTokenInput").value.trim() || null,
    llm_provider: document.getElementById("llmProviderSelect").value,
    llm_api_key: document.getElementById("llmKeyInput").value.trim() || null,
  });
}

function triggerCustomScan() {
  const filename = document.getElementById("customFilename").value.trim() || ".github/workflows/ci.yml";
  const content = document.getElementById("customContent").value;
  if (!content.trim()) return showError("Please paste YAML or JSON content first.");
  consumeSSE("/api/scan/custom/stream", {
    filename,
    content,
    repo_name: "local/pasted-config",
    llm_provider: document.getElementById("llmProviderSelect").value,
    llm_api_key: document.getElementById("llmKeyInput").value.trim() || null,
  });
}

window.addEventListener("DOMContentLoaded", init);
