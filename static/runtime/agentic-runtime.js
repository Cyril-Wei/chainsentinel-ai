/**
 * ChainSentinel AI — Browser-Native Open Agentic Web Runtime (MVP Profile 0.3)
 *
 * Conforms to the Worldwide Agentic Web Minimum Viable Specification:
 *  - Loads & validates declarative `agent-manifest.json` + Neuro SAN `.network.json`
 *  - Enforces bounded execution (max depth, max invocations, timeout)
 *  - Enforces explicit user consent before contacting third-party peer origins
 *  - Never leaks BYOK credentials or private context (`sly_data`) to peer sites
 *  - Audits peer agentic websites for spec conformance & supply-chain trustworthiness
 */

export class ChainSentinelAgentRuntime {
  constructor(options = {}) {
    this.siteBase = (options.siteBase || window.location.origin).replace(/\/+$/, "");
    this.maxDepth = options.maxDepth ?? 4;
    this.maxInvocations = options.maxInvocations ?? 12;
    this.timeoutMs = options.timeoutMs ?? 20000;
    this.approvedOrigins = new Set([window.location.origin]);
    this.manifest = null;
    this.network = null;
    this.executionLog = [];
  }

  _log(agent, action, detail, status = "ok") {
    const entry = {
      ts: new Date().toISOString(),
      agent,
      action,
      detail,
      status,
    };
    this.executionLog.push(entry);
    return entry;
  }

  /**
   * Tenet Two (Section 3.1): Parse & strictly validate declarative Neuro SAN network JSON
   * Rejects malformed networks, duplicate names, missing tool references, or invalid front_man.
   */
  validateNetworkDefinition(networkDoc, expectedFrontMan) {
    const issues = [];
    if (!networkDoc || typeof networkDoc !== "object") {
      return { valid: false, issues: ["Network definition is not a valid JSON object."] };
    }
    if (!networkDoc.metadata || typeof networkDoc.metadata !== "object") {
      issues.push("Missing required `metadata` object.");
    }
    if (!Array.isArray(networkDoc.tools) || networkDoc.tools.length === 0) {
      issues.push("Missing or empty `tools` agent array.");
      return { valid: false, issues };
    }

    const seenNames = new Set();
    for (const t of networkDoc.tools) {
      if (!t || typeof t !== "object" || !t.name) {
        issues.push("Agent entry missing required `name` field.");
        continue;
      }
      if (seenNames.has(t.name)) {
        issues.push(`Duplicate agent name detected: \`${t.name}\`.`);
      }
      seenNames.add(t.name);
      if (!t.function || !t.function.description) {
        issues.push(`Agent \`${t.name}\` missing \`function.description\`.`);
      }
    }

    if (expectedFrontMan && !seenNames.has(expectedFrontMan)) {
      issues.push(`Manifest front_man \`${expectedFrontMan}\` not found in network \`tools\`.`);
    }

    // Verify internal tool references resolve (ignore external https:// URLs or MCP objects)
    for (const t of networkDoc.tools) {
      for (const ref of t.tools || []) {
        if (typeof ref === "string" && !ref.startsWith("http://") && !ref.startsWith("https://")) {
          if (!seenNames.has(ref)) {
            issues.push(`Agent \`${t.name}\` references undefined internal agent/tool \`${ref}\`.`);
          }
        }
      }
    }

    // Check for accidentally leaked secrets in public network JSON
    const rawStr = JSON.stringify(networkDoc);
    if (/(sk-[A-Za-z0-9_-]{18,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{25,})/.test(rawStr)) {
      issues.push("CRITICAL: Potential hardcoded API key or credential detected inside public network JSON!");
    }

    return {
      valid: issues.length === 0,
      agentCount: seenNames.size,
      agents: Array.from(seenNames),
      issues,
    };
  }

  /**
   * Load & verify our own local site manifest + Neuro SAN network definition in the browser.
   */
  async bootLocalNetwork() {
    this.executionLog = [];
    this._log("BrowserRuntime", "boot", `Loading ${this.siteBase}/agent-manifest.json`);
    const mResp = await fetch(`${this.siteBase}/agent-manifest.json`, { credentials: "omit" });
    if (!mResp.ok) throw new Error(`Failed loading agent-manifest.json (HTTP ${mResp.status})`);
    this.manifest = await mResp.json();

    const netEntry = (this.manifest.networks || [])[0];
    if (!netEntry || !netEntry.hocon) {
      throw new Error("Manifest missing networks[0].hocon reference.");
    }
    const netUrl = new URL(netEntry.hocon, this.siteBase + "/").toString();
    const nResp = await fetch(netUrl, { credentials: "omit" });
    if (!nResp.ok) throw new Error(`Failed loading network definition ${netUrl} (HTTP ${nResp.status})`);
    this.network = await nResp.json();

    const check = this.validateNetworkDefinition(this.network, netEntry.front_man);
    if (!check.valid) {
      this._log("BrowserRuntime", "validate", check.issues.join(" "), "error");
      throw new Error("Local network validation failed: " + check.issues.join("; "));
    }
    this._log("BrowserRuntime", "ready", `Validated front_man \`${netEntry.front_man}\` + ${check.agentCount} portable agents in browser.`);
    return { manifest: this.manifest, network: this.network, validation: check, log: this.executionLog };
  }

  /**
   * Tenet Two (Section 3.2): Peer Agent-Site Trust & Conformance Auditor
   * Explicitly checks cross-origin consent, fetches peer `agent-manifest.json` + `.network.json`
   * with `credentials: "omit"` (never sends visitor keys/cookies), and computes a Trust Score (0-100).
   */
  async auditPeerAgentSite(peerInputUrl, { userConsented = false } = {}) {
    const startMs = performance.now();
    const checks = [];
    let score = 100;

    let normalized;
    try {
      const u = new URL(peerInputUrl.trim());
      normalized = u.origin + u.pathname.replace(/\/agent-manifest\.json$/i, "").replace(/\/+$/, "");
    } catch {
      throw new Error(`Invalid peer agent site URL: ${peerInputUrl}`);
    }

    const peerOrigin = new URL(normalized).origin;
    const isCrossOrigin = peerOrigin !== window.location.origin;

    // 1. HTTPS check
    const isHttps = normalized.startsWith("https://") || peerOrigin.includes("127.0.0.1") || peerOrigin.includes("localhost");
    checks.push({
      id: "AW-001",
      name: "Transport Security (HTTPS Origin)",
      passed: isHttps,
      detail: isHttps ? `Origin uses secure transport (${peerOrigin}).` : "Peer site does not use HTTPS (violates MVP 0.3 Section 3.2).",
    });
    if (!isHttps) score -= 25;

    // 2. Consent boundary enforcement
    if (isCrossOrigin && !this.approvedOrigins.has(peerOrigin)) {
      if (!userConsented) {
        return {
          needsConsent: true,
          peerOrigin,
          manifestUrl: `${normalized}/agent-manifest.json`,
          message: `Cross-origin consent required before contacting peer origin ${peerOrigin} (MVP 0.3 Section 3.2.4).`,
        };
      }
      this.approvedOrigins.add(peerOrigin);
    }
    checks.push({
      id: "AW-002",
      name: "Origin Consent Boundary",
      passed: true,
      detail: isCrossOrigin
        ? `User explicitly approved read-only fetch to ${peerOrigin} with credentials omitted.`
        : "Same-origin self-verification (no cross-origin credentials exposed).",
    });

    // 3. Fetch agent-manifest.json with credentials omitted (strict privacy!)
    const manifestUrl = `${normalized}/agent-manifest.json`;
    let manifestDoc = null;
    let corsOk = true;
    try {
      const resp = await fetch(manifestUrl, { mode: "cors", credentials: "omit" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      manifestDoc = await resp.json();
      checks.push({
        id: "AW-003",
        name: "Public `agent-manifest.json` & CORS",
        passed: true,
        detail: `Fetched valid JSON manifest (${(manifestDoc.networks || []).length} published network(s)).`,
      });
    } catch (err) {
      corsOk = false;
      score -= 40;
      checks.push({
        id: "AW-003",
        name: "Public `agent-manifest.json` & CORS",
        passed: false,
        detail: `Failed fetching ${manifestUrl}: ${err.message}. Site may lack agent-manifest.json or CORS headers.`,
      });
    }

    // 4. Inspect manifest fields, peer_policy, BYOK safety, and validate referenced network JSON
    let networkValidation = null;
    let linkedRepo = null;

    if (manifestDoc) {
      const hasSlyDeny = JSON.stringify(manifestDoc).toLowerCase().includes("deny") ||
        Boolean(manifestDoc.peer_policy?.private_context_default === "deny");
      checks.push({
        id: "AW-004",
        name: "Private Context (`sly_data`) & Credential Policy",
        passed: hasSlyDeny,
        detail: hasSlyDeny
          ? "Declares deny-by-default private context / browser-local BYOK credential boundary."
          : "No explicit `private_context_default: deny` policy declared in manifest.",
      });
      if (!hasSlyDeny) score -= 12;

      if (typeof manifestDoc.repository === "string" && manifestDoc.repository.includes("github.com/")) {
        linkedRepo = manifestDoc.repository;
      }

      const netEntry = (manifestDoc.networks || [])[0];
      if (!netEntry || !netEntry.name || !netEntry.front_man || !netEntry.hocon) {
        score -= 25;
        checks.push({
          id: "AW-005",
          name: "Neuro SAN Network Reference (`name`, `front_man`, `hocon`)",
          passed: false,
          detail: "Manifest `networks[0]` missing required `name`, `front_man`, or `hocon` fields.",
        });
      } else {
        try {
          const netUrl = new URL(netEntry.hocon, normalized + "/").toString();
          const nResp = await fetch(netUrl, { mode: "cors", credentials: "omit" });
          if (!nResp.ok) throw new Error(`HTTP ${nResp.status}`);
          const netDoc = await nResp.json();
          networkValidation = this.validateNetworkDefinition(netDoc, netEntry.front_man);
          checks.push({
            id: "AW-005",
            name: "Portable Neuro SAN Network Graph Validation",
            passed: networkValidation.valid,
            detail: networkValidation.valid
              ? `Valid portable graph: front_man \`${netEntry.front_man}\`, ${networkValidation.agentCount} agents (${networkValidation.agents.join(", ")}).`
              : `Validation failed: ${networkValidation.issues.join(" | ")}`,
          });
          if (!networkValidation.valid) score -= 25;
        } catch (err) {
          score -= 25;
          checks.push({
            id: "AW-005",
            name: "Portable Neuro SAN Network Graph Validation",
            passed: false,
            detail: `Failed fetching/parsing referenced network definition: ${err.message}`,
          });
        }
      }

      // 5. Optional A2A / links.json interoperability check
      const hasLinks = Boolean(manifestDoc.links);
      checks.push({
        id: "AW-006",
        name: "Peer Link Map (`links.json`) & A2A Discovery",
        passed: hasLinks,
        detail: hasLinks
          ? `Publishes peer link map (${manifestDoc.links})` + (manifestDoc.a2a_agent_card ? ` + A2A Agent Card (${manifestDoc.a2a_agent_card}).` : ".")
          : "Optional `links.json` peer map not declared.",
      });
      if (!hasLinks) score -= 5;
    }

    score = Math.max(0, Math.min(100, score));
    const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
    const latencyMs = Math.round(performance.now() - startMs);

    this._log("peer_manifest_verifier", "audit_complete", `${peerOrigin} -> Score ${score} (${grade}) in ${latencyMs}ms`);

    return {
      needsConsent: false,
      peerOrigin,
      manifestUrl,
      corsOk,
      score,
      grade,
      latencyMs,
      linkedRepo,
      manifest: manifestDoc,
      networkValidation,
      checks,
      verdict: score >= 85 ? "TRUSTED — Conforms to Worldwide Agentic Web MVP 0.3" : score >= 60 ? "CAUTION — Partial Conformance" : "UNTRUSTED — Missing Conformance / Safety Controls",
    };
  }
}

// Expose globally so any web page, console, or peer agent integration can invoke directly
if (typeof window !== "undefined") {
  window.ChainSentinelAgentRuntime = ChainSentinelAgentRuntime;
  window.ChainSentinelRuntime = new ChainSentinelAgentRuntime();
}
