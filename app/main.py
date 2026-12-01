from __future__ import annotations
import json
from pathlib import Path
from typing import Dict
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from .models import AuditReport, CustomYamlRequest, ScanRequest, ScannedFile
from .orchestrator import stream_audit_pipeline

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="ChainSentinel AI",
    description="Multi-Agent Supply-Chain, GitHub Actions & MCP Security Orchestrator",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory store for recent reports (supports export endpoints)
REPORT_STORE: Dict[str, AuditReport] = {}

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def index():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "ChainSentinel AI", "agents": 4, "rules": 12}


@app.get("/api/presets")
async def presets():
    return {
        "presets": [
            {
                "id": "sample:pwn-request-ai",
                "label": "Vulnerable AI Repo Benchmark (Offline)",
                "badge": "CRITICAL DEMO",
                "description": "4-file benchmark featuring Pwn Request, Expression Injection, Artifact Poisoning & MCP Root Exposure",
            },
            {
                "id": "sample:hardened-reference",
                "label": "Hardened CI Reference (FP Test)",
                "badge": "GRADE A",
                "description": "Demonstrates CriticAgent false-positive suppression on env-bound & maintainer-gated workflows",
            },
            {
                "id": "google/adk-python",
                "label": "google/adk-python (Live GitHub)",
                "badge": "LIVE REPO",
                "description": "Google Agent Development Kit — live real-time GitHub Actions audit",
            },
            {
                "id": "modelcontextprotocol/servers",
                "label": "modelcontextprotocol/servers (Live)",
                "badge": "LIVE REPO",
                "description": "Official MCP reference servers — live CI/CD supply-chain scan",
            },
            {
                "id": "langchain-ai/langchain",
                "label": "langchain-ai/langchain (Live)",
                "badge": "LIVE REPO",
                "description": "High-velocity AI orchestration repo — live workflow audit",
            },
        ]
    }


@app.post("/api/scan/stream")
async def scan_stream(req: ScanRequest):
    async def event_gen():
        async for evt in stream_audit_pipeline(
            repo_input=req.repo,
            github_token=req.github_token,
            llm_provider=req.llm_provider,
            llm_api_key=req.llm_api_key,
        ):
            if evt.get("event") == "complete" and "report" in evt:
                rep = AuditReport(**evt["report"])
                REPORT_STORE[rep.audit_id] = rep
            yield f"data: {json.dumps(evt, ensure_ascii=False)}\n\n"

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.post("/api/scan/custom/stream")
async def scan_custom_stream(req: CustomYamlRequest):
    kind = "mcp_config" if req.filename.endswith(".json") else "workflow"
    sf = ScannedFile(
        path=req.filename,
        kind=kind,
        lines=len(req.content.splitlines()),
        content=req.content,
    )

    async def event_gen():
        async for evt in stream_audit_pipeline(
            custom_file=sf,
            custom_repo_name=req.repo_name,
            llm_provider=req.llm_provider,
            llm_api_key=req.llm_api_key,
        ):
            if evt.get("event") == "complete" and "report" in evt:
                rep = AuditReport(**evt["report"])
                REPORT_STORE[rep.audit_id] = rep
            yield f"data: {json.dumps(evt, ensure_ascii=False)}\n\n"

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.post("/api/scan")
async def scan_sync(req: ScanRequest):
    final_report = None
    async for evt in stream_audit_pipeline(
        repo_input=req.repo,
        github_token=req.github_token,
        llm_provider=req.llm_provider,
        llm_api_key=req.llm_api_key,
    ):
        if evt.get("event") == "error":
            raise HTTPException(status_code=400, detail=evt["message"])
        if evt.get("event") == "complete":
            final_report = AuditReport(**evt["report"])
            REPORT_STORE[final_report.audit_id] = final_report
    if not final_report:
        raise HTTPException(status_code=500, detail="Audit pipeline failed to produce a report.")
    return final_report


@app.get("/api/report/{audit_id}/markdown")
async def export_markdown(audit_id: str):
    rep = REPORT_STORE.get(audit_id)
    if not rep:
        raise HTTPException(status_code=404, detail="Audit report not found.")
    return PlainTextResponse(
        rep.markdown_report,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="chainsentinel-{audit_id}.md"'},
    )


@app.get("/api/report/{audit_id}/sarif")
async def export_sarif(audit_id: str):
    rep = REPORT_STORE.get(audit_id)
    if not rep:
        raise HTTPException(status_code=404, detail="Audit report not found.")
    return JSONResponse(
        rep.sarif_report,
        headers={"Content-Disposition": f'attachment; filename="chainsentinel-{audit_id}.sarif.json"'},
    )


@app.get("/api/report/{audit_id}/patch")
async def export_patch(audit_id: str):
    rep = REPORT_STORE.get(audit_id)
    if not rep:
        raise HTTPException(status_code=404, detail="Audit report not found.")
    return PlainTextResponse(
        rep.combined_patch_diff or "# No automated patches required.\n",
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="chainsentinel-{audit_id}.patch"'},
    )
