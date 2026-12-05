"""Plan task 7.1: API endpoints (upload, context, repos, analyse with progress, findings, detail, dashboard)."""

from fixtures import needs_official
import time

import pytest
from fastapi.testclient import TestClient

from proofpath import api
from proofpath.main import app
from proofpath.service import Service


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(api, "SERVICE", Service())
    return TestClient(app)


def wait(client, job):
    for _ in range(300):
        j = client.get(f"/api/analyse/{job['job_id']}").json()
        if j["status"] != "running":
            return j
        time.sleep(0.02)
    raise AssertionError("analysis did not finish")


CSV = ("finding_id,application_id,cwe,title,severity,scan_type,file_path,line_number,repository_name\n"
       "U-1,APP-T35-TIX,639,IDOR,HIGH,SAST,src/main/java/com/t35/synthetic/tickets/transfer/"
       "TicketTransferRepository.java,20,event-ticketing\n"
       "U-2,APP-T35-TIX,639,IDOR,NOPE,SAST,x.java,3,event-ticketing\n")


def test_upload_csv_reports_rows_and_errors(client):
    r = client.post("/api/upload", json={"filename": "dump.csv", "content": CSV}).json()
    assert r["loaded"] == 1 and len(r["errors"]) == 1 and "U-2" in r["errors"][0]
    assert client.post("/api/upload", json={"filename": "dump.txt", "content": "x"}).status_code == 400


@needs_official
def test_demo_analyse_with_progress_and_dashboard(client):
    assert client.post("/api/demo").json()["total_findings"] == 72
    job = client.post("/api/analyse", json={}).json()
    assert job["total"] == 72
    assert wait(client, job)["status"] == "done"
    d = client.get("/api/dashboard").json()
    assert d["analysed"] == 72 and sum(d["by_verdict"].values()) == 72
    assert d["time_saved_estimate"]["is_estimate"] and d["time_saved_estimate"]["assumptions"]
    assert d["queue"][0]["risk"] >= d["queue"][-1]["risk"]


@needs_official
def test_findings_filters_and_detail(client):
    client.post("/api/demo")
    wait(client, client.post("/api/analyse", json={"finding_ids": ["CASE-006", "CASE-001"]}).json())
    rows = client.get("/api/findings", params={"verdict": "LIKELY_VALID"}).json()
    assert [r["finding_id"] for r in rows] == ["CASE-006"] and rows[0]["colour"] == "red"
    assert client.get("/api/findings", params={"verdict": "LIKELY_VALID_DEFECT"}).json() == rows  # official alias
    d = client.get("/api/findings/CASE-006").json()
    assert d["verdict"]["label"] == "LIKELY_VALID" and len(d["verdict"]["paths"]) == 2
    assert d["location"]["lines"] and client.get("/api/findings/NOPE").status_code == 404


@needs_official
def test_context_and_repos(client):
    client.post("/api/demo")
    c = client.get("/api/context/APP-T35-LAB").json()
    assert c["found"] and "deployment_profile" in c["missing"] and c["findings"]
    assert client.get("/api/context/APP-NOPE").json()["found"] is False
    repos = {r["snapshot_id"]: r for r in client.get("/api/repos").json()}
    assert repos["CASE-006"]["kind"] == "official" and repos["fleet-maintenance"]["java_files"] > 5


@needs_official
def test_code_snippets_refuse_traversal(client):
    client.post("/api/demo")
    ok = client.get("/api/findings/CASE-006/code", params={"path": "PayrollRepository.java", "start": 17, "end": 24})
    assert ok.status_code == 200 and any(x["flagged"] for x in ok.json()["lines"])
    assert client.get("/api/findings/CASE-006/code", params={"path": "../../etc/passwd"}).status_code in (400, 404)


def test_apps_list_for_the_context_picker(client):
    client.post("/api/demo")
    apps = {a["app_id"]: a for a in client.get("/api/apps").json()}
    assert apps["APP-T35-TIX"]["findings"] > 0 and "deployment_profile" in apps["APP-T35-LAB"]["missing"]


def test_calibration_pairs_splits_by_finding_id_and_excludes_case_002(client):
    service = api.SERVICE
    service.load_demo()
    service.start_analysis(["T35-FLT-001", "T35-FLT-002"], background=False)

    result = client.get("/api/calibration").json()
    assert result["fields"] == {
        "join": "finding_id",
        "confidence": "verdict.fp_confidence.total",
        "predicted_label": "verdict.label",
        "ground_truth_label": "labels_{split}.json: labels[].label",
    }

    train = result["splits"]["train"]
    test = result["splits"]["test"]
    # labels_train.json now holds the 12 organiser historical cases (teammate's change), which are not
    # findings, so train has no predictions; the team findings are the test split.
    assert train["records"] == [] and train["missing_predictions"][0] == {"finding_id": "HIST-001",
                                                                          "reason": "finding_not_loaded"}
    assert test["records"][0]["finding_id"] == "T35-FLT-002"
    assert test["records"][0]["label"] == "LIKELY_FALSE_POSITIVE"
    assert test["records"][0]["verdict"]["label"] == "LIKELY_FALSE_POSITIVE"
    assert sum(b["count"] for b in test["buckets"]) == 1
    assert test["missing_predictions"][0] == {"finding_id": "T35-FLT-005", "reason": "not_analysed"}

    case_002 = next(item for item in result["unlabelled"] if item["finding_id"] == "CASE-002")
    assert case_002["label"] is None
    assert case_002["fp_confidence"] is None
    from proofpath.datapaths import has_official_data  # CASE-002 is loaded (not analysed) when the zip is present
    assert case_002["prediction_status"] == ("not_analysed" if has_official_data() else "finding_not_loaded")


def test_reject_and_edit_actions_record_notes_and_refreshable_history(client):
    service = api.SERVICE
    service.load_demo()
    service.start_analysis(["T35-FLT-001"], background=False)
    endpoint = "/api/findings/T35-FLT-001/review"

    rejected = client.post(endpoint, json={
        "action": "REJECT", "reviewer": "Analyst One", "final_label": "LIKELY_VALID",
        "notes": "The route evidence supports a real defect.",
    })
    assert rejected.status_code == 200
    assert rejected.json()["review"]["action"] == "REJECT"

    too_short = client.post(endpoint, json={
        "action": "EDIT", "reviewer": "Analyst One", "final_label": "NEEDS_MANUAL_REVIEW",
        "notes": "too short",
    })
    assert too_short.status_code == 422

    edited = client.post(endpoint, json={
        "action": "EDIT", "reviewer": "Analyst One", "final_label": "NEEDS_MANUAL_REVIEW",
        "notes": "The missing deployment fact prevents a firm decision.",
    })
    assert edited.status_code == 200
    history = client.get("/api/findings/T35-FLT-001/reviews").json()
    assert [item["action"] for item in history] == ["REJECT", "EDIT"]
    assert history[-1]["notes"] == "The missing deployment fact prevents a firm decision."
    assert history[-1]["reviewer"] == "Analyst One" and history[-1]["timestamp"]

    events = client.get("/api/audit", params={"finding_id": "T35-FLT-001"}).json()
    reviews = [event for event in events if event["action"] == "REVIEW"]
    assert [event["payload"]["action"] for event in reviews] == ["REJECT", "EDIT"]
    assert reviews[-1]["actor"] == "Analyst One"
    assert reviews[-1]["payload"]["notes"] == history[-1]["notes"]
    assert client.get("/api/audit/verify").json()["ok"] is True
