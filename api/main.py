"""CodeGuard REST API + web dashboard.

Run:  uvicorn api.main:app --reload
Docs: http://localhost:8000/docs
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from codeguard import __version__, scan_path
from codeguard.models import Finding, ScanResult, Severity
from codeguard.report import to_html, to_sarif
from codeguard.rules import RULES

from . import database as db
from .workspace import WorkspaceError, cleanup, clone_github, extract_zip, new_workspace

DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"
MAX_UPLOAD_BYTES = int(os.getenv("CODEGUARD_MAX_UPLOAD_MB", "50")) * 1024 * 1024


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="CodeGuard API", version=__version__, lifespan=lifespan,
              description="Automated security code scanner (SAST) - scan GitHub repos or ZIP uploads.")


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; img-src 'self' data:; script-src 'self'")
    return response


class GitHubScanRequest(BaseModel):
    repo_url: str = Field(..., examples=["https://github.com/OWASP/NodeGoat"])
    branch: str | None = Field(None, examples=["main"])


def _run_scan(workdir: Path, target: str, source: str, branch: str | None = None) -> dict:
    result = scan_path(workdir, display_name=target)
    scan_id = db.save_scan(result, source, branch)
    return db.get_scan(scan_id)


def _result_from_db(scan: dict) -> ScanResult:
    result = ScanResult(target=scan["target"], files_scanned=scan["files_scanned"] or 0,
                        lines_scanned=scan["lines_scanned"] or 0, duration_ms=scan["duration_ms"] or 0)
    result.findings = [Finding(f["rule_id"], f["title"], Severity.parse(f["severity"]), f["file"], f["line"],
                               f["col"] or 1, f["snippet"] or "", f["message"] or "", f["fix"] or "",
                               f["cwe"] or "", f["owasp"] or "") for f in scan["findings"]]
    return result


# ----------------------------------------------------------------------------- API
@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__}


@app.post("/api/scans/github", status_code=201)
def scan_github(req: GitHubScanRequest):
    workdir = new_workspace()
    try:
        target = clone_github(req.repo_url, req.branch, workdir)
        return _run_scan(workdir, target, "github", req.branch)
    except WorkspaceError as exc:
        db.save_failed_scan(req.repo_url, "github", str(exc), req.branch)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        cleanup(workdir)


@app.post("/api/scans/upload", status_code=201)
def scan_upload(file: UploadFile = File(...)):
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Please upload a .zip file of your project")
    workdir = new_workspace()
    try:
        archive = workdir / "upload.zip"
        size = 0
        with open(archive, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="ZIP file is too large")
                out.write(chunk)
        src = workdir / "src"
        src.mkdir()
        extract_zip(archive, src)
        return _run_scan(src, Path(file.filename).stem, "upload")
    except WorkspaceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        cleanup(workdir)


@app.get("/api/scans")
def list_scans(limit: int = 50):
    return db.list_scans(min(max(limit, 1), 200))


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int):
    if not db.delete_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    return Response(status_code=204)


@app.get("/api/scans/{scan_id}/report.html", response_class=HTMLResponse)
def html_report(scan_id: int):
    scan = get_scan(scan_id)
    return HTMLResponse(to_html(_result_from_db(scan)), headers={
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
        "Content-Disposition": f'inline; filename="codeguard-report-{scan_id}.html"'})


@app.get("/api/scans/{scan_id}/report.sarif")
def sarif_report(scan_id: int):
    scan = get_scan(scan_id)
    return Response(to_sarif(_result_from_db(scan)), media_type="application/sarif+json",
                    headers={"Content-Disposition": f'attachment; filename="codeguard-{scan_id}.sarif"'})


@app.get("/api/stats")
def get_stats():
    return db.stats()


@app.get("/api/rules")
def list_rules():
    return [{"id": r.id, "title": r.title, "severity": str(r.severity), "languages": r.languages,
             "cwe": r.cwe, "owasp": r.owasp} for r in RULES]


# ----------------------------------------------------------------------------- Dashboard
app.mount("/static", StaticFiles(directory=DASHBOARD_DIR / "static"), name="static")


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(DASHBOARD_DIR / "index.html")
