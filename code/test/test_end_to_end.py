"""Phase 7 done-when: upload, analyse, review and export, end to end through the API."""

import json
import time

from fastapi.testclient import TestClient

from proofpath import api
from proofpath.audit import AuditLog
from proofpath.export import to_html, to_markdown
from proofpath.main import app
from proofpath.service import Service


def test_upload_analyse_review_export(monkeypatch):
    monkeypatch.setattr(api, "SERVICE", Service(audit=AuditLog()))
    c = TestClient(app)
    dump = json.dumps([{
        "finding_id": "E2E-1", "application_id": "APP-T35-TIX", "cwe": "639",
        "title": 'IDOR | <script>alert("x")</script>',
        "severity": "HIGH", "scan_type": "SAST", "line_number": 20, "end_line": 23,
        "file_path": "src/main/java/com/t35/synthetic/tickets/transfer/TicketTransferRepository.java",
        "repository_name": "event-ticketing"}])
    up = c.post("/api/upload", json={"filename": "scan.json", "content": dump}).json()
    assert up["loaded"] == 1, up
    job = c.post("/api/analyse", json={"finding_ids": ["E2E-1"]}).json()
    for _ in range(200):
        if c.get(f"/api/analyse/{job['job_id']}").json()["status"] == "done":
            break
        time.sleep(0.02)
    d = c.get("/api/findings/E2E-1").json()
    assert d["verdict"]["label"] == "LIKELY_VALID" and d["review"]["status"] == "awaiting review"
    accept = c.post("/api/findings/E2E-1/review", json={
        "action": "ACCEPT", "reviewer": "Priya", "notes": "The original recommendation is supported.",
    })
    assert accept.status_code == 200
    edit_note = "Reviewer noted <b>unsafe</b> | *literal*"
    edit = c.post("/api/findings/E2E-1/review", json={
        "action": "EDIT", "reviewer": "Priya", "final_label": "LIKELY_FALSE_POSITIVE", "notes": edit_note,
    })
    assert edit.status_code == 200

    pkg = json.loads(c.get("/api/findings/E2E-1/export", params={"format": "json"}).text)
    assert pkg["finding"]["finding_id"] == "E2E-1" and pkg["finding"]["duplicate_of"] is None
    assert pkg["review"]["final_label"] == "LIKELY_FALSE_POSITIVE" and pkg["seal"].startswith("sha256:")
    assert [item["action"] for item in pkg["review_history"]] == ["ACCEPT", "EDIT"]
    assert pkg["review_history"][-1]["notes"] == edit_note
    assert pkg["scores"]["fp_confidence"]["factors"] and pkg["scores"]["reference"]["factors"]
    assert pkg["recommendation"]["what_would_change"]
    assert all(isinstance(item["evidence"], list) and isinstance(item["contradictions"], list)
               for item in pkg["rule_results"])
    assert any(event["action"] == "REVIEW" and event["payload"]["action"] == "EDIT"
               and event["payload"]["notes"] == edit_note for event in pkg["audit"]["events"])
    assert pkg["audit"]["chain"]["ok"]
    files = {f["file"].rsplit("/", 1)[-1] for f in pkg["inspected_files"]}
    assert {"SupportReassignService.java", "TicketTransferRepository.java"} <= files
    assert pkg["disclaimer"].startswith("Scores are decision support, not approval")
    assert pkg["next_action"].startswith("Record the false-positive decision")

    md = c.get("/api/findings/E2E-1/export", params={"format": "md"})
    assert md.headers["content-disposition"].endswith('.md"')
    assert all(section in md.text for section in (
        "## Rule results", "## Review history", "## Audit history", "## Duplicate and look-alike information"))
    assert edit_note not in md.text and r"\<b\>unsafe\</b\>" in md.text and "<script>" not in md.text
    edit_timestamp = pkg["review_history"][-1]["timestamp"]
    markdown_timestamp = edit_timestamp.replace("-", r"\-").replace(".", r"\.")
    assert "Priya" in md.text and markdown_timestamp in md.text
    page = c.get("/api/findings/E2E-1/export", params={"format": "html"}).text
    assert all(section in page for section in ("Review history", "Audit history", "Duplicate and look-alike information"))
    assert "@media print" in page and "<script" not in page and "Scores are decision support" in page
    assert "&lt;script&gt;" in page and "&lt;b&gt;unsafe&lt;/b&gt;" in page
    assert "TicketTransferRepository.java:20" in page
    edit_audit_hash = next(event["hash"] for event in pkg["audit"]["events"]
                           if event["action"] == "REVIEW" and event["payload"]["action"] == "EDIT")
    assert "EDIT" in page and "Priya" in page and edit_timestamp in page and edit_audit_hash in page

    render_pkg = json.loads(json.dumps(pkg))
    evidence = next(item for rule in render_pkg["rule_results"]
                    for item in [*rule["evidence"], *rule["contradictions"]])
    evidence["explanation"] = '<script>alert("evidence")</script> | *unsafe*'
    render_pkg["finding"]["cwe"] = None
    render_pkg["finding"]["severity"] = None
    safe_md, safe_html = to_markdown(render_pkg), to_html(render_pkg)
    assert "<script>" not in safe_md and r"\<script\>" in safe_md
    assert "&lt;script&gt;" in safe_html and "<script>alert" not in safe_html
    assert "**CWE:** Unavailable" in safe_md and "CWE unavailable" in safe_html
    assert "CWE-None" not in safe_html

    actions = [e["action"] for e in c.get("/api/audit").json()]
    assert actions == ["UPLOAD", "ANALYSE", "REVIEW", "REVIEW", "EXPORT", "EXPORT", "EXPORT"]
    assert c.get("/api/audit/verify").json()["ok"]
