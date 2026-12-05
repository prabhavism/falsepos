"""Plan task 7.1: HTTP API (JSON). The web UI (Phase 8) uses only these endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse

from proofpath.export import package, to_html, to_json, to_markdown
from pydantic import BaseModel

from proofpath.repos import UnsafePathError
from proofpath.service import Service

router = APIRouter(prefix="/api")
SERVICE = Service()


def svc() -> Service:
    return SERVICE


def _404(e: KeyError):
    raise HTTPException(404, str(e).strip("'\""))


class AnalyseRequest(BaseModel):
    finding_ids: Optional[list[str]] = None


@router.post("/demo")
def load_demo():
    return svc().load_demo()


class UploadRequest(BaseModel):
    filename: str
    content: str  # the file's text; the browser reads it (no multipart dependency)


@router.post("/upload")
def upload(req: UploadRequest):
    if len(req.content) > 5_000_000:
        raise HTTPException(413, "File too large (limit 5 MB).")
    try:
        return svc().upload(req.content.lstrip("\ufeff"), req.filename)
    except ValueError as e:
        raise HTTPException(400, str(e))


class CodeUploadRequest(BaseModel):
    name: str  # the code folder name; findings match it through repository_name
    content_base64: str  # the zip's bytes, base64 (no multipart dependency)
    replace: bool = False


@router.post("/code")
def upload_code(req: CodeUploadRequest):
    import base64
    import binascii

    from proofpath.code_upload import MAX_ZIP_BYTES

    if len(req.content_base64) > MAX_ZIP_BYTES * 4 // 3 + 4:
        raise HTTPException(413, f"Zip too large (limit {MAX_ZIP_BYTES // 1_000_000} MB).")
    try:
        data = base64.b64decode(req.content_base64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(400, "content_base64 is not valid base64")
    try:
        return svc().upload_code(req.name, data, req.replace)
    except FileExistsError as e:
        raise HTTPException(409, str(e))
    except (ValueError, UnsafePathError) as e:
        raise HTTPException(400, str(e))


@router.get("/unmatched")
def unmatched_findings():
    """Loaded findings whose code folder or application is not loaded, with the closest name."""
    return svc().unmatched()


@router.get("/pending")
def pending():
    """Findings a re-scan would cover: never analysed, or analysed before their code changed."""
    return svc().pending()


@router.post("/reset")
def reset():
    svc().reset()
    return {"ok": True}


@router.get("/repos")
def repos():
    return svc().repos()


@router.get("/apps")
def apps():
    return svc().apps()


@router.get("/context/{app_id}")
def context(app_id: str):
    return svc().context(app_id)


@router.post("/analyse")
def start_analysis(req: AnalyseRequest | None = None):
    try:
        return svc().start_analysis(req.finding_ids if req else None).view()
    except KeyError as e:
        _404(e)


@router.get("/analyse/{job_id}")
def progress(job_id: str):
    job = svc().jobs.get(job_id)
    if job is None:
        raise HTTPException(404, f"unknown job {job_id}")
    return job.view()


@router.get("/findings")
def findings(verdict: Optional[str] = None, severity: Optional[str] = None, cwe: Optional[str] = None,
             app: Optional[str] = None, scan_type: Optional[str] = None, q: Optional[str] = None,
             review: Optional[str] = None, sort: str = "risk"):
    try:
        return svc().list(verdict, severity, cwe, app, scan_type, q, review, sort)
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.get("/findings/{fid}")
def finding_detail(fid: str):
    try:
        return svc().detail(fid)
    except KeyError as e:
        _404(e)


@router.get("/findings/{fid}/code")
def code(fid: str, path: str, start: int = 1, end: int = 0):
    try:
        return svc().code(fid, path, start, end or start)
    except KeyError as e:
        _404(e)
    except UnsafePathError as e:
        raise HTTPException(400, str(e))


class WhatIfRequest(BaseModel):
    path: str
    content: str
    actor: str = "demo"


@router.post("/findings/{fid}/whatif")
def whatif(fid: str, body: WhatIfRequest):
    """Live flip demo: re-analyse with one file edited in memory (samples on disk are never changed)."""
    try:
        return svc().whatif(fid, body.path, body.content, body.actor)
    except KeyError as e:
        _404(e)
    except (UnsafePathError, ValueError) as e:
        raise HTTPException(400, str(e))


@router.get("/findings/{fid}/whatif/suggest")
def whatif_suggest(fid: str):
    try:
        return svc().whatif_suggest(fid) or {"path": None, "explanation": "No ready-made edit: there is no protected route to copy a check from, or no unprotected route to add it to. Edit any file yourself to try a change."}
    except KeyError as e:
        _404(e)


class ReviewRequest(BaseModel):
    action: str  # ACCEPT | REJECT | EDIT | NEEDS_REVIEW, or the official button text
    reviewer: str
    final_label: Optional[str] = None
    notes: str = ""


@router.post("/findings/{fid}/review")
def review(fid: str, req: ReviewRequest):
    try:
        r = svc().review(fid, req.action, req.reviewer, req.final_label, req.notes)
    except KeyError as e:
        _404(e)
    except ValueError as e:  # pydantic ValidationError is a ValueError: plain message for the UI
        msg = "; ".join(x["msg"].removeprefix("Value error, ") for x in getattr(e, "errors", lambda: [])()) or str(e)
        raise HTTPException(422, msg)
    return {"review": r.model_dump(mode="json"), "state": svc().review_state(fid)}


@router.get("/findings/{fid}/reviews")
def reviews(fid: str):
    return [r.model_dump(mode="json") for r in svc().reviews.get(fid, [])]


@router.get("/findings/{fid}/export")
def export(fid: str, format: str = "json"):
    fmt = format.lower()
    if fmt not in ("json", "md", "markdown", "html"):
        raise HTTPException(400, "format must be json, md or html")
    try:
        pkg = package(svc(), fid)
    except KeyError as e:
        _404(e)
    svc().audit.append("analyst", "EXPORT", fid, {"format": fmt, "seal": pkg["seal"]})
    name = f"evidence-{fid}"
    if fmt == "html":
        return HTMLResponse(to_html(pkg))
    if fmt in ("md", "markdown"):
        return PlainTextResponse(to_markdown(pkg), media_type="text/markdown",
                                 headers={"Content-Disposition": f'attachment; filename="{name}.md"'})
    return PlainTextResponse(to_json(pkg), media_type="application/json",
                             headers={"Content-Disposition": f'attachment; filename="{name}.json"'})


@router.get("/audit")
def audit(finding_id: Optional[str] = None):
    return [e.model_dump(mode="json") for e in svc().audit.events(finding_id)]


@router.get("/audit/verify")
def audit_verify():
    return svc().audit.verify()


@router.get("/dashboard")
def dashboard():
    return svc().dashboard()


@router.get("/calibration")
def calibration():
    return svc().calibration()
